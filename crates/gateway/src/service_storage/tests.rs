use super::*;
use crate::control::NoopControlPlane;
use crate::file_multipart_repository::FileMultipartRepository;
use crate::managed::{
    InMemoryManagedRepository, ManagedSettlementState, PostgresManagedRepository,
};
use crate::multipart_staging::{DestinationCommitPermit, MultipartIdentity, StagingQuotaLimits};
use std::sync::Mutex;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri};
use axum::routing::any;

type ProviderRequests = Arc<Mutex<Vec<(Method, String)>>>;

#[tokio::test]
async fn scratch_repro_managed_multipart_record_usage() {
    use crate::control::{AuthorizationGrant, UsageAuthorization};
    use crate::managed::{
        ManagedLogicalOperationIntent, ManagedLogicalOperationState, ManagedMutationKind,
        ManagedPublicationRecipe, ManagedRouteFence, PhysicalWriteIntent,
    };

    let repository = Arc::new(InMemoryManagedRepository::new());
    let logical = LogicalObjectKey::new("tenant-a", "bucket-a", "key-a");
    // Deterministic multipart identity exactly like the server derives it.
    let upload_id = "upload-scratch";
    let fingerprint = "fingerprint-a";
    let identity_bytes = format!("{upload_id}\0{fingerprint}");
    let operation_id = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, identity_bytes.as_bytes());
    let receipt_id = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, identity_bytes.as_bytes());
    let fence: ManagedRouteFence = repository.route_fence("tenant-a").await.unwrap();
    let generation = uuid::Uuid::now_v7();
    let physical_key = generation_physical_key(&logical, generation);
    let destination = crate::transaction::ObjectDestination {
        backend_id: "primary".to_string(),
        bucket: "provider-bucket".to_string(),
        logical_key: logical.object_key(),
        physical_key: physical_key.clone(),
        workspace_binding: None,
    };
    let child_scope = crate::transaction::ManagedOperationScope::deterministic_child(
        operation_id,
        "tenant-a".to_string(),
        fence.namespace_epoch,
        &destination,
        crate::transaction::ManagedChildRole::Primary,
    );
    let max_processed_bytes = 1024 * 1024;
    let intent = ManagedLogicalOperationIntent {
        operation_id,
        receipt_id,
        logical: logical.clone(),
        kind: ManagedMutationKind::Put,
        generation,
        fence,
        expected_authority_cas: None,
        prior_logical_size: 0,
        primary_child_operation_id: child_scope.operation_id,
        backend_id: "primary".to_string(),
        provider_bucket: "provider-bucket".to_string(),
        physical_key: physical_key.clone(),
        occurred_at_ms: crate::transaction::unix_time_ms(),
        rate_version: 1,
        route: UsageRoute::PutObject,
        request_kind: RequestKind::Write,
        max_processed_bytes,
        publication_recipe: Some(ManagedPublicationRecipe {
            version: MANAGED_PUBLICATION_RECIPE_VERSION,
            placement_version: 1,
            primary_backend_id: "primary".to_string(),
            replica_backend_id: None,
            metadata: BTreeMap::from([(
                "content-type".to_string(),
                "application/json".to_string(),
            )]),
            primary_status: CopyStatus::Ready,
            replica_status: CopyStatus::Absent,
        }),
    };
    repository
        .admit_logical_operation(intent.clone(), max_processed_bytes * 4)
        .await
        .expect("admit logical operation");
    let child = PhysicalWriteIntent {
        intent_id: child_scope.operation_id,
        tenant_id: "tenant-a".to_string(),
        backend_id: "primary".to_string(),
        storage_identity: test_storage_identity(),
        credential_epoch: 1,
        provider_bucket: "provider-bucket".to_string(),
        physical_key: physical_key.clone(),
        versioning_mode: crate::managed::BackendVersioningMode::Enabled,
        versioning_capability: crate::managed::BackendVersioningCapability::Required,
        lease_owner: "writer".to_string(),
    };
    repository
        .begin_physical_write(child)
        .await
        .expect("begin physical write");

    let events = Arc::new(Mutex::new(Vec::new()));
    let (primary, _) = FakeDestination::new("primary", None, events.clone());
    let inner = ManagedReplicatedSink {
        repository: repository.clone(),
        logical: logical.clone(),
        generation,
        placement: Placement {
            version: 1,
            primary_backend_id: "primary".to_string(),
            replica_backend_id: None,
        },
        logical_operation_id: Some(operation_id),
        expected_cas: None,
        metadata: BTreeMap::from([("content-type".to_string(), "application/json".to_string())]),
        primary: Box::new(primary),
        replica: None,
        output: None,
        finished: false,
    };
    let mut sink = ManagedLogicalSink {
        inner: Box::new(inner),
        repository: repository.clone(),
        operation_id,
        expected_output_size: None,
        expected_output_digest: None,
        usage_recorded: false,
        committed: false,
    };

    let body = b"abc";
    sink.write(Bytes::copy_from_slice(body)).await.unwrap();
    sink.verify_output(
        3,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    )
    .await
    .unwrap();

    let authorization = UsageAuthorization::new(
        operation_id,
        receipt_id,
        "bucket-a".to_string(),
        UsageRoute::CompleteMultipartUpload,
        RequestKind::Write,
        max_processed_bytes,
    );
    let grant = AuthorizationGrant::new(&authorization, chrono::Utc::now(), 1);
    let usage = UsageEvent::from_grant(&grant, 3, 3).with_operation_id(operation_id);
    sink.record_usage_evidence(&usage)
        .await
        .expect("record usage evidence (managed logical)");
    let operation = repository
        .logical_operation(operation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(operation.state, ManagedLogicalOperationState::Completing);
    assert!(operation.evidence.is_some());
}

#[tokio::test]
async fn scratch_repro_managed_multipart_full_publish() {
    use crate::control::{AuthorizationGrant, UsageAuthorization};
    use crate::managed::{
        ManagedLogicalOperationIntent, ManagedLogicalOperationState, ManagedMutationKind,
        ManagedPublicationRecipe, ManagedRouteFence, PhysicalWriteIntent,
    };
    use crate::multipart_completion::MultipartCompletionCoordinator;
    use crate::multipart_staging::{
        CompletePart, CompletionAcquire, MultipartLifecycle, MultipartPart,
        MultipartRepository as _, MultipartSnapshot, MultipartUpload, now_ms,
    };
    use crate::transaction::{
        DirectOperationScope, FileOperationJournal, ObjectDestination as TxObjectDestination,
        OperationRecord, StoredObjectMeta,
    };
    use sha2::Digest;

    struct OwnedScratchPath(PathBuf);
    impl OwnedScratchPath {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("maskura-scratch-{}", uuid::Uuid::now_v7())))
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    // The launcher owns TMPDIR and cleans it only after the child has exited.
    let directory = OwnedScratchPath::new();
    let staging = Arc::new(
        FileMultipartRepository::open(
            directory.path().join("multipart"),
            StagingQuotaLimits::new(1024 * 1024, 1024 * 1024).unwrap(),
        )
        .unwrap(),
    );
    let journal = Arc::new(FileOperationJournal::open(directory.path().join("journal")).unwrap());
    let identity = MultipartIdentity {
        tenant_id: "tenant-a".to_string(),
        credential_policy_id: "policy-a".to_string(),
        bucket: "bucket-a".to_string(),
        key: "key-a".to_string(),
        upload_id: uuid::Uuid::now_v7().to_string(),
    };
    let user_metadata = BTreeMap::from([
        ("content-type".to_string(), "customer-type".to_string()),
        (
            "content-encoding".to_string(),
            "customer-encoding".to_string(),
        ),
    ]);
    let representation = BTreeMap::from([("content-encoding".to_string(), "gzip".to_string())]);
    let metadata = crate::transaction::metadata::encode_with_representation(
        "application/json",
        &representation,
        &user_metadata,
    )
    .unwrap();
    let now = now_ms();
    staging
        .create(MultipartUpload {
            identity: identity.clone(),
            namespace_epoch: None,
            snapshot: MultipartSnapshot {
                metadata: metadata.clone(),
                tags: BTreeMap::new(),
                checksum_mode: None,
                destination: serde_json::json!({"kind": "managed"}),
                plugin_snapshot: serde_json::json!({}),
                max_staged_bytes: 1024 * 1024,
                verified_policy: None,
                encryption_seed: None,
            },
            lifecycle: MultipartLifecycle::Open,
            staged_bytes: 0,
            reserved_bytes: 0,
            created_at_ms: now,
            expires_at_ms: now + 60_000,
            updated_at_ms: now,
            tombstone_until_ms: None,
            complete_request_fingerprint: None,
            completion_lease_owner: None,
            completion_lease_expires_at_ms: None,
            completion_fencing_token: 0,
            destination_operation_id: None,
            publishing_started_at_ms: None,
            destination_commit: None,
            completion_result: None,
        })
        .await
        .unwrap();
    let pending = staging.begin_part(&identity, 1, 8, now).await.unwrap();
    let artifact_key = pending.artifact_key.clone();
    staging
        .commit_part(
            &identity,
            &pending,
            MultipartPart {
                upload_id: identity.upload_id.clone(),
                part_number: 1,
                attempt: pending.attempt,
                artifact_key: artifact_key.clone(),
                etag: "\"part\"".to_string(),
                checksum_sha256: "part-sha".to_string(),
                size_bytes: 8,
                created_at_ms: now,
            },
        )
        .await
        .unwrap();
    let lease = match staging
        .acquire_completion(
            &identity,
            "fingerprint-a",
            &[CompletePart {
                part_number: 1,
                etag: "\"part\"".to_string(),
                checksum_sha256: Some("part-sha".to_string()),
            }],
            "worker-a",
            now_ms() + 60_000,
            now_ms(),
        )
        .await
        .unwrap()
    {
        CompletionAcquire::Acquired(lease) => lease,
        _ => panic!("completion lease was not acquired"),
    };
    let fingerprint = "fingerprint-a";
    let operation_id = DestinationCommitPermit::deterministic_operation_id(&identity, fingerprint);
    let receipt_id = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_X500, operation_id.as_bytes());

    // Managed side, exactly like begin_managed_put_sink.
    let repository = Arc::new(InMemoryManagedRepository::new());
    let logical = LogicalObjectKey::new(&identity.tenant_id, &identity.bucket, &identity.key);
    let fence: ManagedRouteFence = repository.route_fence(&identity.tenant_id).await.unwrap();
    let generation = uuid::Uuid::now_v7();
    let physical_key = generation_physical_key(&logical, generation);
    let destination = crate::transaction::ObjectDestination {
        backend_id: "primary".to_string(),
        bucket: "provider-bucket".to_string(),
        logical_key: logical.object_key(),
        physical_key: physical_key.clone(),
        workspace_binding: None,
    };
    let child_scope = crate::transaction::ManagedOperationScope::deterministic_child(
        operation_id,
        identity.tenant_id.clone(),
        fence.namespace_epoch,
        &destination,
        crate::transaction::ManagedChildRole::Primary,
    );
    let max_processed_bytes = 1024 * 1024;
    let intent = ManagedLogicalOperationIntent {
        operation_id,
        receipt_id,
        logical: logical.clone(),
        kind: ManagedMutationKind::Put,
        generation,
        fence,
        expected_authority_cas: None,
        prior_logical_size: 0,
        primary_child_operation_id: child_scope.operation_id,
        backend_id: "primary".to_string(),
        provider_bucket: "provider-bucket".to_string(),
        physical_key: physical_key.clone(),
        occurred_at_ms: crate::transaction::unix_time_ms(),
        rate_version: 1,
        route: UsageRoute::PutObject,
        request_kind: RequestKind::Write,
        max_processed_bytes,
        publication_recipe: Some(ManagedPublicationRecipe {
            version: MANAGED_PUBLICATION_RECIPE_VERSION,
            placement_version: 1,
            primary_backend_id: "primary".to_string(),
            replica_backend_id: None,
            metadata: metadata.clone(),
            primary_status: CopyStatus::Ready,
            replica_status: CopyStatus::Absent,
        }),
    };
    repository
        .admit_logical_operation(intent.clone(), max_processed_bytes * 4)
        .await
        .expect("admit logical operation");
    let child = PhysicalWriteIntent {
        intent_id: child_scope.operation_id,
        tenant_id: identity.tenant_id.clone(),
        backend_id: "primary".to_string(),
        storage_identity: test_storage_identity(),
        credential_epoch: 1,
        provider_bucket: "provider-bucket".to_string(),
        physical_key: physical_key.clone(),
        versioning_mode: crate::managed::BackendVersioningMode::Enabled,
        versioning_capability: crate::managed::BackendVersioningCapability::Required,
        lease_owner: "writer".to_string(),
    };
    let physical_lease = repository
        .begin_physical_write(child)
        .await
        .expect("begin physical write");

    // Journal destination operation, exactly like begin_streaming_sink does.
    let coordinator =
        MultipartCompletionCoordinator::new(staging.clone(), journal.clone()).unwrap();
    coordinator
        .open_operation(
            OperationRecord::direct_intent(
                DirectOperationScope {
                    operation_id,
                    tenant_id: identity.tenant_id.clone(),
                },
                TxObjectDestination {
                    backend_id: "Managed".to_string(),
                    bucket: identity.bucket.clone(),
                    logical_key: identity.key.clone(),
                    physical_key: identity.key.clone(),
                    workspace_binding: None,
                },
                crate::transaction::ExpectedObject {
                    metadata: metadata.clone(),
                    ..crate::transaction::ExpectedObject::default()
                },
            ),
            &identity,
            fingerprint,
        )
        .await
        .unwrap();

    assert_eq!(
        journal
            .get(operation_id)
            .await
            .unwrap()
            .unwrap()
            .expected
            .metadata,
        metadata
    );

    // Managed sink over a fake provider destination.
    let events = Arc::new(Mutex::new(Vec::new()));
    let (primary, _) = FakeDestination::new("primary", None, events.clone());
    let primary = primary.with_lease(physical_lease);
    let inner = ManagedReplicatedSink {
        repository: repository.clone(),
        logical: logical.clone(),
        generation,
        placement: Placement {
            version: 1,
            primary_backend_id: "primary".to_string(),
            replica_backend_id: None,
        },
        logical_operation_id: Some(operation_id),
        expected_cas: None,
        metadata: metadata.clone(),
        primary: Box::new(primary),
        replica: None,
        output: None,
        finished: false,
    };
    let mut sink: Box<dyn ObjectSinkTransaction> = Box::new(ManagedLogicalSink {
        inner: Box::new(inner),
        repository: repository.clone(),
        operation_id,
        expected_output_size: None,
        expected_output_digest: None,
        usage_recorded: false,
        committed: false,
    });

    let transformed = b"transformed-output";
    sink.write(Bytes::copy_from_slice(transformed))
        .await
        .unwrap();
    let digest = hex::encode(sha2::Sha256::digest(transformed));
    sink.verify_output(transformed.len() as u64, &digest)
        .await
        .unwrap();

    let precommit = crate::multipart_staging::MultipartCompletionResult {
        etag: None,
        checksum_sha256: digest.clone(),
        version_id: None,
        source_bytes: 8,
        size_bytes: transformed.len() as u64,
        pipeline_evidence: None,
    };
    let authorization = UsageAuthorization::new(
        operation_id,
        receipt_id,
        identity.bucket.clone(),
        UsageRoute::CompleteMultipartUpload,
        RequestKind::Write,
        max_processed_bytes,
    );
    let grant = AuthorizationGrant::new(&authorization, chrono::Utc::now(), 1);
    let usage = UsageEvent::from_grant(&grant, precommit.source_bytes, precommit.size_bytes)
        .with_operation_id(operation_id);

    let result = coordinator
        .publish(
            &identity,
            fingerprint,
            lease.fencing_token,
            precommit,
            &usage,
            &mut sink,
        )
        .await;
    let result = match result {
        Ok(result) => result,
        Err(error) => panic!("publish failed: {error:?} / {error}"),
    };
    assert_eq!(result.size_bytes, transformed.len() as u64);
    let operation = repository
        .logical_operation(operation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(operation.state, ManagedLogicalOperationState::Committed);
    assert!(operation.evidence.is_some());
    assert_eq!(operation.intent.receipt_id, receipt_id);
    assert_eq!(
        operation.intent.publication_recipe.unwrap().metadata,
        metadata
    );
    assert_eq!(
        repository.get(&logical).await.unwrap().unwrap().metadata,
        metadata
    );
    let _ = StoredObjectMeta::default();
}

use std::path::{Path, PathBuf};

#[test]
fn service_backend_parser_accepts_exact_valid_entries() {
    let backends = parse_service_backends(
            "aws|https://s3.us-east-1.amazonaws.com|us-east-1|bucket.one|AKIA123|secret+/=;r2|https://account.r2.cloudflarestorage.com|auto|bucket-two|key|secret",
        )
        .unwrap();

    assert_eq!(backends.len(), 2);
    assert_eq!(backends[0].provider, "aws");
    assert_eq!(backends[1].bucket, "bucket-two");

    let managed = parse_service_backends(
            "b2|managed-primary|account-123|2|https://s3.us-east-005.backblazeb2.com|us-east-005|managed-bucket|rotated-key|rotated-secret",
        )
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(managed.provider_kind(), "b2");
    assert_eq!(managed.provider_instance_id(), Some("managed-primary"));
    assert_eq!(managed.provider_account_id(), Some("account-123"));
    assert_eq!(managed.credential_epoch(), Some(2));
    assert_eq!(managed.placement_weight, 1);
    assert_eq!(managed.placement_capacity_units, 1);
    assert_eq!(managed.id(), "b2:managed-primary");
    assert_eq!(
        managed.storage_identity().unwrap().canonical_endpoint,
        "https://s3.us-east-005.backblazeb2.com/"
    );
    let weighted = parse_service_backends(
            "b2|managed-secondary|account-123|3|4|5|https://s3.us-east-005.backblazeb2.com|us-east-005|managed-bucket-two|rotated-key|rotated-secret",
        )
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(weighted.placement_weight, 4);
    assert_eq!(weighted.placement_capacity_units, 5);
    assert!(
        parse_service_backends(
            "b2|managed-primary|2|https://s3.example|us-east-1|bucket|key|secret"
        )
        .unwrap_err()
        .contains("nine managed identity fields")
    );
}

#[test]
fn transactional_managed_launch_requires_identified_b2_or_aws_pool_with_static_policy() {
    let repository = Arc::new(InMemoryManagedRepository::new());
    let managed = parse_service_backends(
            "b2|managed-primary|account-123|1|https://s3.us-east-005.backblazeb2.com|us-east-005|managed-bucket|key|secret",
        )
        .unwrap();
    let storage = ServiceStorage::with_management(
        managed,
        repository.clone(),
        ManagedStreamingMode::Enforce,
        PLACEMENT_VERSION_V1,
    );
    assert!(storage.validate_managed_launch_configuration().is_ok());

    let mixed_pool = parse_service_backends(
            "b2|managed-primary|account-123|1|1|1|https://s3.us-east-005.backblazeb2.com|us-east-005|managed-bucket|key|secret;aws|managed-replica|account-456|2|3|2|https://s3.us-east-1.amazonaws.com|us-east-1|managed-bucket-two|key|secret",
        )
        .unwrap();
    assert!(
        ServiceStorage::with_management(
            mixed_pool,
            repository.clone(),
            ManagedStreamingMode::Enforce,
            PLACEMENT_VERSION_V1,
        )
        .validate_managed_launch_configuration()
        .is_ok()
    );

    let mut missing_epoch = parse_service_backends(
            "aws|managed-primary|account-123|1|https://s3.us-east-1.amazonaws.com|us-east-1|bucket|key|secret",
        )
        .unwrap();
    missing_epoch[0].credential_epoch = None;
    let mut invalid_placement = parse_service_backends(
            "b2|managed-primary|account-123|1|https://s3.us-east-005.backblazeb2.com|us-east-005|bucket|key|secret",
        )
        .unwrap();
    invalid_placement[0].placement_weight = 0;

    for invalid in [
            Vec::new(),
            parse_service_backends(
                "r2|provider-one|account-123|1|https://s3.example|us-east-1|bucket|key|secret",
            )
            .unwrap(),
            parse_service_backends(
                "minio|provider-one|account-123|1|https://s3.example|us-east-1|bucket|key|secret",
            )
            .unwrap(),
            parse_service_backends(
                "custom|provider-one|account-123|1|https://s3.example|us-east-1|bucket|key|secret",
            )
            .unwrap(),
            parse_service_backends(
                "AWS|provider-one|account-123|1|https://s3.example|us-east-1|bucket|key|secret",
            )
            .unwrap(),
            parse_service_backends(
                "B2|provider-one|account-123|1|https://s3.example|us-east-1|bucket|key|secret",
            )
            .unwrap(),
            parse_service_backends(
                "b2|https://s3.example|us-east-1|bucket|key|secret",
            )
            .unwrap(),
            parse_service_backends(
                "b2|managed-primary|account-123|1|http://s3.example|us-east-1|bucket|key|secret",
            )
            .unwrap(),
            parse_service_backends(
                "aws|managed-primary|account-123|1|http://s3.example|us-east-1|bucket|key|secret",
            )
            .unwrap(),
            parse_service_backends(
                "b2|duplicate|account-1|1|1|1|https://s3.example|us-east-1|bucket-one|key|secret;b2|duplicate|account-2|1|1|1|https://s3.example|us-east-1|bucket-two|key|secret",
            )
            .unwrap(),
            missing_epoch,
            invalid_placement,
        ] {
            let storage = ServiceStorage::with_management(
                invalid,
                repository.clone(),
                ManagedStreamingMode::Enforce,
                PLACEMENT_VERSION_V1,
            );
            assert!(storage.validate_managed_launch_configuration().is_err());
        }
    for invalid_policy in [
        "b2|one|account-1|1|0|1|https://s3.example|us-east-1|bucket|key|secret",
        "b2|one|account-1|1|1|0|https://s3.example|us-east-1|bucket|key|secret",
        "b2|one|account-1|1|18446744073709551615|2|https://s3.example|us-east-1|bucket|key|secret",
    ] {
        assert!(parse_service_backends(invalid_policy).is_err());
    }
}

#[test]
fn managed_placement_is_weighted_order_independent_and_has_distinct_replica() {
    let first = parse_service_backends(
            "b2|one|account-1|1|1|1|https://s3.example|us-east-1|bucket-one|key|secret;b2|two|account-2|1|3|1|https://s3.example|us-east-1|bucket-two|key|secret;b2|three|account-3|1|2|1|https://s3.example|us-east-1|bucket-three|key|secret",
        )
        .unwrap();
    let second = vec![first[2].clone(), first[0].clone(), first[1].clone()];
    let logical = LogicalObjectKey::new("tenant", "bucket", "key");
    let first_placement = ServiceStorage::new(first).placement(&logical).unwrap();
    let second_placement = ServiceStorage::new(second).placement(&logical).unwrap();
    assert_eq!(first_placement, second_placement);
    assert_ne!(
        first_placement.primary_backend_id,
        first_placement.replica_backend_id.unwrap()
    );
}

#[test]
fn service_backend_parser_rejects_missing_extra_and_empty_fields() {
    for value in [
        "aws|https://s3.example|us-east-1|bucket|access",
        "aws|https://s3.example|us-east-1|bucket|access|secret|extra",
        "aws|https://s3.example|us-east-1|bucket|access|secret;",
        "",
    ] {
        assert!(parse_service_backends(value).is_err(), "accepted {value:?}");
    }

    for empty_field in 0..6 {
        let mut fields = [
            "aws",
            "https://s3.example",
            "us-east-1",
            "bucket",
            "access",
            "secret",
        ];
        fields[empty_field] = " ";
        assert!(
            parse_service_backends(&fields.join("|")).is_err(),
            "accepted empty field {empty_field}",
        );
    }
}

#[test]
fn service_backend_parser_rejects_malformed_fields_without_echoing_values() {
    let malformed = [
        "aws/provider|https://s3.example|us-east-1|bucket|access|secret",
        "aws|not-a-url|us-east-1|bucket|access|secret",
        "aws|https://user@s3.example|us-east-1|bucket|access|secret",
        "aws|https://s3.example?credential=secret|us-east-1|bucket|access|secret",
        "aws|https://s3.example|us/east/1|bucket|access|secret",
        "aws|https://s3.example|us-east-1|bucket/name|access|secret",
        "aws|https://s3.example|us-east-1|bucket|ACCESS KEY VALUE|secret",
        "aws|https://s3.example|us-east-1|bucket|access|secret\nvalue",
    ];
    for value in malformed {
        let error = parse_service_backends(value).unwrap_err();
        assert!(!error.contains(value));
        assert!(!error.contains("credential=secret"));
        assert!(!error.contains("ACCESS KEY VALUE"));
        assert!(!error.contains("secret\nvalue"));
    }
}

async fn purge_provider_mock(
    State(requests): State<ProviderRequests>,
    method: Method,
    uri: Uri,
) -> axum::response::Response {
    requests
        .lock()
        .unwrap()
        .push((method.clone(), uri.to_string()));
    if method == Method::GET && uri.query() == Some("versioning") {
        axum::response::Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/xml")
            .body(Body::from(
                r#"<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>"#,
            ))
            .unwrap()
    } else if method == Method::HEAD {
        axum::response::Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())
            .unwrap()
    } else {
        axum::response::Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Body::empty())
            .unwrap()
    }
}

fn authority() -> ObjectAuthority {
    ObjectAuthority {
        logical: LogicalObjectKey::new("tenant", "bucket", "key"),
        generation: uuid::Uuid::parse_str("018f0000-0000-7000-8000-000000000001").unwrap(),
        digest: "abc123".to_string(),
        size: 42,
        metadata: BTreeMap::new(),
        placement_version: 1,
        primary_backend_id: "primary".to_string(),
        primary_version_id: None,
        replica_backend_id: Some("replica".to_string()),
        primary_status: CopyStatus::Ready,
        replica_status: CopyStatus::Ready,
        tombstone: false,
        cas_version: 1,
        created_at_ms: 0,
        updated_at_ms: 0,
    }
}

#[derive(Default)]
struct MetadataProvider {
    object: Mutex<Option<(axum::http::HeaderMap, Bytes)>>,
    puts: std::sync::atomic::AtomicUsize,
}

async fn metadata_provider(
    State(provider): State<Arc<MetadataProvider>>,
    request: axum::http::Request<Body>,
) -> axum::response::Response {
    let (parts, body) = request.into_parts();
    if parts.method == Method::GET && parts.uri.query().is_some_and(|q| q.contains("versioning")) {
        return axum::response::Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/xml")
            .body(Body::from(
                r#"<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>"#,
            ))
            .unwrap();
    }
    if parts.method == Method::PUT {
        provider
            .puts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        let mut headers = axum::http::HeaderMap::new();
        for (name, value) in &parts.headers {
            if name == axum::http::header::CONTENT_TYPE
                || name == axum::http::header::CONTENT_ENCODING
                || name.as_str().starts_with("x-amz-meta-")
            {
                headers.insert(name, value.clone());
            }
        }
        *provider.object.lock().unwrap() = Some((headers, bytes));
        return axum::response::Response::builder()
            .status(StatusCode::OK)
            .header("etag", "\"synthetic\"")
            .body(Body::empty())
            .unwrap();
    }
    let Some((headers, bytes)) = provider.object.lock().unwrap().clone() else {
        return axum::response::Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())
            .unwrap();
    };
    let mut response = axum::response::Response::builder()
        .status(StatusCode::OK)
        .header("content-length", bytes.len())
        .header("etag", "\"synthetic\"");
    for (name, value) in &headers {
        response = response.header(name, value);
    }
    response
        .body(if parts.method == Method::HEAD {
            Body::empty()
        } else {
            Body::from(bytes)
        })
        .unwrap()
}

#[tokio::test]
async fn managed_versioned_metadata_is_bound_through_commit_and_tampered_repair_fails() {
    use crate::control::{AuthorizationGrant, UsageAuthorization};
    let provider = Arc::new(MetadataProvider::default());
    let router = Router::new()
        .fallback(any(metadata_provider))
        .with_state(provider.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let repository = Arc::new(InMemoryManagedRepository::new());
    let backends = parse_service_backends("aws|managed-primary|account|1|https://provider.example|us-east-1|provider-bucket|key|secret").unwrap();
    let mut capabilities = managed_test_capabilities();
    capabilities.versioning = VersioningCapability::Unsupported;
    let storage = Arc::new(
        ServiceStorage::with_management(
            backends,
            repository.clone(),
            ManagedStreamingMode::Enforce,
            1,
        )
        .with_managed_capabilities(Some(capabilities)),
    );
    let client = Client::from_conf(
        aws_sdk_s3::Config::builder()
            .behavior_version_latest()
            .credentials_provider(Credentials::new(
                "synthetic",
                "synthetic",
                None,
                None,
                "test",
            ))
            .region(Region::new("us-east-1"))
            .endpoint_url(endpoint)
            .force_path_style(true)
            .build(),
    );
    storage.clients.write().await[0] = Some(client);
    let journal: Arc<dyn OperationJournal> =
        Arc::new(crate::transaction::InMemoryOperationJournal::durable_for_test());
    let logical = LogicalObjectKey::new("tenant", "bucket", "key");
    let operation_id = uuid::Uuid::now_v7();
    let receipt_id = uuid::Uuid::now_v7();
    let user_metadata = BTreeMap::from([
        ("project".to_string(), "synthetic".to_string()),
        ("content-encoding".to_string(), "customer".to_string()),
    ]);
    let representation = BTreeMap::from([("content-encoding".to_string(), "gzip".to_string())]);
    let record = crate::transaction::metadata::encode_with_representation(
        "text/plain",
        &representation,
        &user_metadata,
    )
    .unwrap();
    let mut sink = storage
        .begin_managed_put_sink_with_metadata(
            journal.clone(),
            capabilities,
            logical.clone(),
            "text/plain",
            operation_id,
            receipt_id,
            crate::transaction::unix_time_ms(),
            1,
            1024,
            None,
            0,
            record.clone(),
        )
        .await
        .unwrap();
    let parent = repository
        .logical_operation(operation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        parent.intent.publication_recipe.as_ref().unwrap().metadata,
        record
    );
    let child = journal
        .get(parent.intent.primary_child_operation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        crate::transaction::metadata::decode(&child.expected.metadata)
            .unwrap()
            .user_metadata,
        user_metadata
    );
    sink.write(Bytes::from_static(b"abc")).await.unwrap();
    sink.verify_output(
        3,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    )
    .await
    .unwrap();
    let auth = UsageAuthorization::new(
        operation_id,
        receipt_id,
        "bucket",
        UsageRoute::CompleteMultipartUpload,
        RequestKind::Write,
        1024,
    );
    let grant = AuthorizationGrant::new(&auth, chrono::Utc::now(), 1);
    sink.record_usage_evidence(&UsageEvent::from_grant(&grant, 3, 3))
        .await
        .unwrap();
    sink.complete(DestinationCommitAuthority::SinglePut)
        .await
        .unwrap();
    let authority = repository.get(&logical).await.unwrap().unwrap();
    assert_eq!(authority.metadata, record);
    let committed = repository
        .logical_operation(operation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(committed.intent.receipt_id, receipt_id);
    assert_eq!(
        committed.evidence.unwrap().payload["route"],
        UsageRoute::CompleteMultipartUpload.as_str()
    );
    let head = storage.head_authoritative(&logical).await.unwrap().unwrap();
    assert_eq!(head.content_encoding(), Some("gzip"));
    assert_eq!(
        head.metadata()
            .unwrap()
            .get("content-encoding")
            .map(String::as_str),
        Some("customer")
    );
    assert_eq!(
        head.metadata().unwrap().get("project").map(String::as_str),
        Some("synthetic")
    );
    let opened = storage
        .open_authoritative(&logical, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        opened
            .metadata()
            .unwrap()
            .get("project")
            .map(String::as_str),
        Some("synthetic")
    );
    assert_eq!(
        opened.body.collect().await.unwrap().into_bytes(),
        Bytes::from_static(b"abc")
    );
    let repair = RepairRecord::copy(
        RepairKind::Replica,
        &authority,
        Some(storage.backends[0].id()),
        storage.backends[0].id(),
        RepairTargetRole::Replica,
        1,
    );
    let before = provider.puts.load(std::sync::atomic::Ordering::SeqCst);
    provider
        .object
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .0
        .insert("content-encoding", "br".parse().unwrap());
    assert!(
        storage
            .head_authoritative(&logical)
            .await
            .unwrap()
            .is_none()
    );
    let error = storage
        .execute_repair(journal.clone(), capabilities, &repair)
        .await
        .unwrap_err();
    assert!(error.contains("does not match authority"), "{error}");
    assert_eq!(
        provider.puts.load(std::sync::atomic::Ordering::SeqCst),
        before
    );
    provider
        .object
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .0
        .insert("content-encoding", "gzip".parse().unwrap());
    provider
        .object
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .0
        .insert("x-amz-meta-project", "tampered".parse().unwrap());
    assert!(
        storage
            .head_authoritative(&logical)
            .await
            .unwrap()
            .is_none()
    );
    let error = storage
        .execute_repair(journal, capabilities, &repair)
        .await
        .unwrap_err();
    assert!(error.contains("does not match authority"), "{error}");
    assert_eq!(
        provider.puts.load(std::sync::atomic::Ordering::SeqCst),
        before
    );
    server.abort();
}

fn purge_request() -> NamespacePurgeRequest {
    NamespacePurgeRequest {
        tenant_id: "tenant".to_string(),
        operation_id: uuid::Uuid::now_v7(),
    }
}

fn managed_test_capabilities() -> BackendCapabilities {
    BackendCapabilities {
        incomplete_upload_discovery:
            crate::transaction::IncompleteUploadDiscovery::ExactKeyAndStartTime,
        abort_incomplete_upload: true,
        cleanup_sla: Some(Duration::from_secs(60)),
        lifecycle_rule: true,
        versioning: crate::transaction::VersioningCapability::Optional,
        conditional_reads: crate::transaction::ConditionalReadCapability::VersionAndEtag,
        response_checksums: crate::transaction::ResponseChecksumCapability::Standard,
        list_operations: crate::transaction::ListCapability::V1AndV2,
        multipart_responses: crate::transaction::MultipartResponseCapability::Standard,
        completion_reconciliation:
            crate::transaction::CompletionReconciliation::HeadWithOperationIdentity,
    }
}

fn test_storage_identity() -> ProviderStorageIdentity {
    ProviderStorageIdentity {
        provider_kind: "test".to_string(),
        provider_instance_id: "managed-primary".to_string(),
        provider_account_id: "test-account".to_string(),
        canonical_endpoint: "https://provider.example/".to_string(),
        region: "test-region-1".to_string(),
    }
}

async fn assert_default_purge_is_unsupported(storage: &ServiceStorage) {
    let request = purge_request();
    assert!(matches!(
        storage.purge_namespace(&request).await.unwrap(),
        NamespacePurgeStatus::Unsupported { .. }
    ));
    assert!(matches!(
        storage.namespace_purge_status(&request).await.unwrap(),
        NamespacePurgeStatus::Unsupported { .. }
    ));
}

#[tokio::test]
async fn namespace_purge_without_authority_is_explicitly_unsupported() {
    let storage = ServiceStorage::new(Vec::new());
    let request = purge_request();
    assert_eq!(
        storage.purge_namespace(&request).await.unwrap(),
        NamespacePurgeStatus::Unsupported {
            reason: "managed namespace purge requires an authority repository".to_string(),
        }
    );
    assert_eq!(
        storage.namespace_purge_status(&request).await.unwrap(),
        NamespacePurgeStatus::Unsupported {
            reason: "managed namespace purge status requires an authority repository".to_string(),
        }
    );
}

#[tokio::test]
async fn empty_namespace_purge_delegates_and_completes_in_memory() {
    let storage = ServiceStorage::with_management(
        Vec::new(),
        Arc::new(InMemoryManagedRepository::new()),
        ManagedStreamingMode::Enforce,
        PLACEMENT_VERSION_V1,
    )
    .with_managed_capabilities(Some(managed_test_capabilities()));
    assert_eq!(
        storage.purge_namespace(&purge_request()).await.unwrap(),
        NamespacePurgeStatus::Complete {
            deleted_versions: 0,
        }
    );
}

#[tokio::test]
async fn committed_delete_settlement_is_replayed_from_durable_operation() {
    let repository = Arc::new(InMemoryManagedRepository::new());
    let backend = parse_service_backends(
            "b2|managed-primary|account-123|1|https://provider.example|test-region|provider-bucket|key|secret",
        )
        .unwrap()
        .pop()
        .unwrap();
    let storage = ServiceStorage::with_management(
        vec![backend],
        repository.clone(),
        ManagedStreamingMode::Enforce,
        PLACEMENT_VERSION_V1,
    );
    let operation_id = uuid::Uuid::now_v7();
    let receipt_id = uuid::Uuid::now_v7();
    let occurred_at_micros = crate::transaction::unix_time_ms() * 1_000 + 123;
    storage
        .delete_authoritative(
            &LogicalObjectKey::new("workspace", "bucket", "missing"),
            operation_id,
            receipt_id,
            occurred_at_micros,
            1,
            0,
        )
        .await
        .unwrap();

    let pending = repository.pending_delete_settlements(10).await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pending[0].evidence.as_ref().unwrap().payload["occurred_at_micros"],
        occurred_at_micros
    );
    let second_operation_id = uuid::Uuid::now_v7();
    let second_receipt_id = uuid::Uuid::now_v7();
    storage
        .delete_authoritative(
            &LogicalObjectKey::new("workspace", "bucket", "other-missing"),
            second_operation_id,
            second_receipt_id,
            occurred_at_micros + 1,
            1,
            0,
        )
        .await
        .unwrap();
    let oldest = repository.pending_delete_settlements(1).await.unwrap()[0]
        .intent
        .clone();
    repository
        .defer_delete_settlement(oldest.operation_id, oldest.receipt_id)
        .await
        .unwrap();
    assert_ne!(
        repository.pending_delete_settlements(1).await.unwrap()[0]
            .intent
            .operation_id,
        oldest.operation_id
    );
    assert_eq!(
        storage
            .reconcile_managed_delete_settlements(&NoopControlPlane, 10)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        repository
            .logical_operation(operation_id)
            .await
            .unwrap()
            .unwrap()
            .settlement_state,
        ManagedSettlementState::Settled
    );
    assert!(
        repository
            .pending_delete_settlements(10)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn namespace_purge_requires_enforce_mode_without_connecting_to_postgres() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgresql://postgres:postgres@127.0.0.1:1/postgres")
        .unwrap();
    let storage = ServiceStorage::with_management(
        Vec::new(),
        Arc::new(PostgresManagedRepository::new(pool)),
        ManagedStreamingMode::Off,
        PLACEMENT_VERSION_V1,
    );
    assert_default_purge_is_unsupported(&storage).await;
}

#[tokio::test]
async fn namespace_purge_deletes_and_verifies_exact_provider_version() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .fallback(any(purge_provider_mock))
        .with_state(requests.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let provider = parse_service_backends(&format!(
        "b2|managed-primary|account-123|1|{endpoint}|us-east-005|bucket|key-one|secret-one"
    ))
    .unwrap()
    .pop()
    .unwrap();
    let repository = Arc::new(InMemoryManagedRepository::new());
    let intent_id = uuid::Uuid::now_v7();
    let lease = repository
        .begin_physical_write(PhysicalWriteIntent {
            intent_id,
            tenant_id: "tenant".to_string(),
            backend_id: provider.id(),
            storage_identity: provider.storage_identity().unwrap(),
            credential_epoch: provider.credential_epoch().unwrap(),
            provider_bucket: "bucket".to_string(),
            physical_key: "managed/physical".to_string(),
            versioning_mode: BackendVersioningMode::Unversioned,
            versioning_capability: BackendVersioningCapability::Optional,
            lease_owner: "writer".to_string(),
        })
        .await
        .unwrap();
    repository
        .commit_physical_write(&lease, &[], Some("version-1"))
        .await
        .unwrap();
    let rotated_provider = parse_service_backends(&format!(
        "b2|managed-primary|account-123|2|{endpoint}|us-east-005|bucket|key-two|secret-two"
    ))
    .unwrap()
    .pop()
    .unwrap();
    assert_eq!(provider.id(), rotated_provider.id());
    assert_eq!(
        provider.storage_identity(),
        rotated_provider.storage_identity()
    );
    assert!(rotated_provider.matches_persisted_identity(
        &provider.storage_identity().unwrap(),
        provider.credential_epoch().unwrap()
    ));
    assert!(!provider.matches_persisted_identity(
        &rotated_provider.storage_identity().unwrap(),
        rotated_provider.credential_epoch().unwrap()
    ));
    let storage = ServiceStorage::with_management(
        vec![rotated_provider],
        repository,
        ManagedStreamingMode::Enforce,
        PLACEMENT_VERSION_V1,
    )
    .with_managed_capabilities(Some(managed_test_capabilities()));
    assert_eq!(
        storage.purge_namespace(&purge_request()).await.unwrap(),
        NamespacePurgeStatus::Complete {
            deleted_versions: 1,
        }
    );
    {
        let requests = requests.lock().unwrap();
        assert!(requests.iter().any(|(method, uri)| {
            method == Method::DELETE
                && uri.starts_with("/bucket/managed/physical?")
                && uri.contains("versionId=version-1")
        }));
        assert!(requests.iter().any(|(method, uri)| {
            method == Method::HEAD
                && uri.starts_with("/bucket/managed/physical?")
                && uri.contains("versionId=version-1")
        }));
    }
    let request_count_after_valid_deletion = requests.lock().unwrap().len();
    let mismatched_identity = PhysicalVersionTarget {
        tenant_id: "tenant".to_string(),
        namespace_epoch: 1,
        backend_id: "b2:managed-primary".to_string(),
        storage_identity: ProviderStorageIdentity {
            provider_account_id: "different-account".to_string(),
            ..storage.backends[0].storage_identity().unwrap()
        },
        credential_epoch: storage.backends[0].credential_epoch().unwrap(),
        provider_bucket: "bucket".to_string(),
        physical_key: "managed/physical".to_string(),
        version_id: Some("version-2".to_string()),
        versioning_mode: BackendVersioningMode::Unversioned,
        versioning_capability: BackendVersioningCapability::Optional,
        write_operation_id: uuid::Uuid::now_v7(),
    };
    assert!(
        storage
            .delete_and_verify_purge_target(&mismatched_identity)
            .await
            .unwrap_err()
            .contains("identity changed")
    );
    let mismatched_endpoint = PhysicalVersionTarget {
        storage_identity: ProviderStorageIdentity {
            canonical_endpoint: "https://other-location.example/".to_string(),
            ..storage.backends[0].storage_identity().unwrap()
        },
        ..mismatched_identity.clone()
    };
    assert!(
        storage
            .delete_and_verify_purge_target(&mismatched_endpoint)
            .await
            .unwrap_err()
            .contains("identity changed")
    );
    assert_eq!(
        requests.lock().unwrap().len(),
        request_count_after_valid_deletion,
        "account or endpoint rotation must fail before issuing deletion"
    );
    let changed_versioning = PhysicalVersionTarget {
        storage_identity: storage.backends[0].storage_identity().unwrap(),
        version_id: None,
        versioning_mode: BackendVersioningMode::Enabled,
        ..mismatched_identity
    };
    assert!(
        storage
            .delete_and_verify_purge_target(&changed_versioning)
            .await
            .unwrap_err()
            .contains("versioning mode changed")
    );
    let unprovable_unversioned = PhysicalVersionTarget {
        versioning_mode: BackendVersioningMode::Unversioned,
        ..changed_versioning
    };
    assert!(
        storage
            .delete_and_verify_purge_target(&unprovable_unversioned)
            .await
            .unwrap_err()
            .contains("cannot prove an unversioned ledger target")
    );
    server.abort();
}

#[tokio::test]
async fn namespace_purge_blocks_unknown_provider_without_forgetting_target() {
    let repository = Arc::new(InMemoryManagedRepository::new());
    let intent_id = uuid::Uuid::now_v7();
    let lease = repository
        .begin_physical_write(PhysicalWriteIntent {
            intent_id,
            tenant_id: "tenant".to_string(),
            backend_id: "missing:bucket".to_string(),
            storage_identity: test_storage_identity(),
            credential_epoch: 1,
            provider_bucket: "bucket".to_string(),
            physical_key: "managed/physical".to_string(),
            versioning_mode: BackendVersioningMode::Enabled,
            versioning_capability: BackendVersioningCapability::Optional,
            lease_owner: "writer".to_string(),
        })
        .await
        .unwrap();
    repository
        .commit_physical_write(&lease, &[], Some("version-1"))
        .await
        .unwrap();
    let storage = ServiceStorage::with_management(
        Vec::new(),
        repository,
        ManagedStreamingMode::Enforce,
        PLACEMENT_VERSION_V1,
    );
    assert!(matches!(
        storage.purge_namespace(&purge_request()).await.unwrap(),
        NamespacePurgeStatus::Blocked { reason }
            if reason.contains("unknown managed backend")
    ));
}

#[tokio::test]
async fn abort_after_lost_put_response_and_retry_ambiguity_preserves_blocking_intent() {
    let repository = Arc::new(InMemoryManagedRepository::new());
    let operation_id = uuid::Uuid::now_v7();
    let lease = repository
        .begin_physical_write(PhysicalWriteIntent {
            intent_id: operation_id,
            tenant_id: "tenant".to_string(),
            backend_id: "mock:bucket".to_string(),
            storage_identity: test_storage_identity(),
            credential_epoch: 1,
            provider_bucket: "bucket".to_string(),
            physical_key: "managed/physical".to_string(),
            versioning_mode: BackendVersioningMode::Enabled,
            versioning_capability: BackendVersioningCapability::Optional,
            lease_owner: "writer".to_string(),
        })
        .await
        .unwrap();
    let journal = Arc::new(crate::transaction::InMemoryOperationJournal::new());
    let operation = crate::transaction::OperationRecord::scoped_intent(
        operation_id,
        ObjectDestination {
            backend_id: "mock:bucket".to_string(),
            bucket: "bucket".to_string(),
            logical_key: "bucket/key".to_string(),
            physical_key: "managed/physical".to_string(),
            workspace_binding: None,
        },
        ExpectedObject::default(),
        "tenant".to_string(),
        lease.namespace_epoch,
    );
    journal.insert_intent(operation).await.unwrap();
    journal.set_open(operation_id, None).await.unwrap();
    journal
        .transition(
            operation_id,
            OperationState::Open,
            OperationState::Completing,
            None,
        )
        .await
        .unwrap();
    journal
        .transition(
            operation_id,
            OperationState::Completing,
            OperationState::Committed,
            Some(&StoredObjectMeta {
                etag: Some("retry-etag".to_string()),
                version_id: Some("observed-retry-version".to_string()),
                superseded_version_ids: Vec::new(),
                version_history_complete: false,
            }),
        )
        .await
        .unwrap();
    let committed = journal.get(operation_id).await.unwrap().unwrap();
    let authority: Arc<dyn ManagedRepository> = repository.clone();
    assert!(matches!(
        settle_managed_intent_from_journal(&authority, &lease, &committed).await,
        Err(TransactionError::CompletionAmbiguous)
    ));
    let request = NamespacePurgeRequest {
        tenant_id: "tenant".to_string(),
        operation_id: uuid::Uuid::now_v7(),
    };
    assert!(matches!(
        repository.purge_namespace(&request).await.unwrap(),
        NamespacePurgeStatus::Blocked { reason }
            if reason.contains("ambiguous provider version history")
    ));
    assert_eq!(
        repository
            .pending_physical_write_intents(10)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn logical_recovery_rejects_child_metadata_before_any_provider_request() {
    for case in [
        "customer",
        "content-type",
        "encoding",
        "identity",
        "unknown-version",
    ] {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new()
            .fallback(any(purge_provider_mock))
            .with_state(requests.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let provider = ServiceBackend {
            provider: "mock".into(),
            provider_instance_id: Some("managed-primary".into()),
            provider_account_id: Some("test-account".into()),
            credential_epoch: Some(1),
            placement_weight: 1,
            placement_capacity_units: 1,
            endpoint: format!("http://{}", listener.local_addr().unwrap()),
            region: "us-east-1".into(),
            bucket: "provider-bucket".into(),
            access_key: "synthetic".into(),
            secret_key: "synthetic".into(),
        };
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let repository = Arc::new(InMemoryManagedRepository::new());
        let logical = LogicalObjectKey::new("tenant", "bucket", "synthetic");
        let generation = uuid::Uuid::now_v7();
        let metadata = crate::transaction::metadata::encode_with_representation(
            "text/plain",
            &BTreeMap::from([("content-encoding".into(), "gzip".into())]),
            &BTreeMap::from([("project".into(), "synthetic".into())]),
        )
        .unwrap();
        let intent = ManagedLogicalOperationIntent {
            operation_id: uuid::Uuid::now_v7(),
            receipt_id: uuid::Uuid::now_v7(),
            logical: logical.clone(),
            kind: ManagedMutationKind::Put,
            generation,
            fence: repository.route_fence("tenant").await.unwrap(),
            expected_authority_cas: None,
            prior_logical_size: 0,
            primary_child_operation_id: uuid::Uuid::now_v7(),
            backend_id: provider.id(),
            provider_bucket: provider.bucket.clone(),
            physical_key: generation_physical_key(&logical, generation),
            occurred_at_ms: crate::transaction::unix_time_ms(),
            rate_version: 1,
            route: UsageRoute::PutObject,
            request_kind: RequestKind::Write,
            max_processed_bytes: 1024,
            publication_recipe: Some(ManagedPublicationRecipe {
                version: MANAGED_PUBLICATION_RECIPE_VERSION,
                placement_version: 1,
                primary_backend_id: provider.id(),
                replica_backend_id: None,
                metadata: metadata.clone(),
                primary_status: CopyStatus::Ready,
                replica_status: CopyStatus::Absent,
            }),
        };
        repository
            .admit_logical_operation(intent.clone(), 4096)
            .await
            .unwrap();
        let physical = PhysicalWriteIntent {
            intent_id: intent.primary_child_operation_id,
            tenant_id: "tenant".into(),
            backend_id: provider.id(),
            storage_identity: provider.storage_identity().unwrap(),
            credential_epoch: 1,
            provider_bucket: provider.bucket.clone(),
            physical_key: intent.physical_key.clone(),
            versioning_mode: BackendVersioningMode::Enabled,
            versioning_capability: BackendVersioningCapability::Optional,
            lease_owner: "writer".into(),
        };
        let lease = repository
            .begin_physical_write(physical.clone())
            .await
            .unwrap();
        repository
            .renew_physical_write_intent(&lease, 0)
            .await
            .unwrap();
        repository
            .record_logical_usage_and_begin_completion(
                intent.operation_id,
                ManagedUsageEvidence {
                    expected_output_digest: Some("digest".into()),
                    expected_output_size: 3,
                    source_bytes: 3,
                    processed_bytes: 3,
                    payload: serde_json::json!({"synthetic": true}),
                },
            )
            .await
            .unwrap();
        let mut child_metadata = metadata;
        child_metadata.extend(BTreeMap::from([
            ("maskura-generation".into(), generation.to_string()),
            (
                "maskura-provider-instance".into(),
                physical.storage_identity.provider_instance_id,
            ),
            (
                "maskura-provider-account".into(),
                physical.storage_identity.provider_account_id,
            ),
            ("maskura-credential-epoch".into(), "1".into()),
        ]));
        let changed = match case {
            "customer" => (":maskura:user:project", "wrong"),
            "content-type" => ("content-type", "application/json"),
            "encoding" => (":maskura:representation:content-encoding", "br"),
            "identity" => ("maskura-provider-account", "wrong"),
            "unknown-version" => (":maskura:metadata-version", "999"),
            _ => unreachable!(),
        };
        child_metadata.insert(changed.0.into(), changed.1.into());
        let journal = Arc::new(crate::transaction::InMemoryOperationJournal::durable_for_test());
        let mut child = crate::transaction::OperationRecord::scoped_intent(
            intent.primary_child_operation_id,
            ObjectDestination {
                backend_id: provider.id(),
                bucket: provider.bucket.clone(),
                logical_key: logical.object_key(),
                physical_key: intent.physical_key.clone(),
                workspace_binding: None,
            },
            ExpectedObject {
                digest: Some("digest".into()),
                size: Some(3),
                metadata: child_metadata,
            },
            "tenant".into(),
            lease.namespace_epoch,
        );
        child.created_at_ms = 0;
        child.updated_at_ms = 0;
        journal.insert_intent(child).await.unwrap();
        journal
            .set_open(intent.primary_child_operation_id, Some("original-upload"))
            .await
            .unwrap();
        journal
            .transition(
                intent.primary_child_operation_id,
                OperationState::Open,
                OperationState::Completing,
                None,
            )
            .await
            .unwrap();
        let storage = ServiceStorage::with_management(
            vec![provider],
            repository.clone(),
            ManagedStreamingMode::Enforce,
            1,
        )
        .with_managed_capabilities(Some(managed_test_capabilities()));
        assert_eq!(
            storage
                .reconcile_managed_logical_operations(
                    journal.clone(),
                    managed_test_capabilities(),
                    Duration::ZERO,
                    10
                )
                .await
                .unwrap(),
            1
        );
        let recovered = repository
            .logical_operation(intent.operation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            recovered.state,
            ManagedLogicalOperationState::RecoveryBlocked,
            "{case}"
        );
        assert_eq!(
            recovered.last_error_class.as_deref(),
            Some("child_metadata_mismatch")
        );
        assert_eq!(
            journal
                .get(intent.primary_child_operation_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            OperationState::Completing
        );
        assert!(repository.get(&logical).await.unwrap().is_none());
        assert!(
            requests.lock().unwrap().is_empty(),
            "{case}: provider reconciliation must not start"
        );
        server.abort();
    }
}

#[tokio::test]
async fn multi_instance_reconciler_skips_fresh_and_recovers_expired_terminal_intent() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .fallback(any(purge_provider_mock))
        .with_state(requests);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let provider = ServiceBackend {
        provider: "mock".to_string(),
        provider_instance_id: Some("managed-primary".to_string()),
        provider_account_id: Some("test-account".to_string()),
        credential_epoch: Some(1),
        placement_weight: 1,
        placement_capacity_units: 1,
        endpoint: format!("http://{}", listener.local_addr().unwrap()),
        region: "us-east-1".to_string(),
        bucket: "bucket".to_string(),
        access_key: "key".to_string(),
        secret_key: "secret".to_string(),
    };
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let repository = Arc::new(InMemoryManagedRepository::new());
    let operation_id = uuid::Uuid::now_v7();
    let lease = repository
        .begin_physical_write(PhysicalWriteIntent {
            intent_id: operation_id,
            tenant_id: "tenant".to_string(),
            backend_id: provider.id(),
            storage_identity: provider.storage_identity().unwrap(),
            credential_epoch: provider.credential_epoch().unwrap(),
            provider_bucket: provider.bucket.clone(),
            physical_key: "managed/physical".to_string(),
            versioning_mode: BackendVersioningMode::Unversioned,
            versioning_capability: BackendVersioningCapability::Optional,
            lease_owner: "writer".to_string(),
        })
        .await
        .unwrap();
    let journal = Arc::new(crate::transaction::InMemoryOperationJournal::new());
    journal
        .insert_intent(crate::transaction::OperationRecord::scoped_intent(
            operation_id,
            ObjectDestination {
                backend_id: provider.id(),
                bucket: provider.bucket.clone(),
                logical_key: "bucket/key".to_string(),
                physical_key: "managed/physical".to_string(),
                workspace_binding: None,
            },
            ExpectedObject::default(),
            "tenant".to_string(),
            lease.namespace_epoch,
        ))
        .await
        .unwrap();
    journal.set_open(operation_id, None).await.unwrap();
    journal
        .transition(
            operation_id,
            OperationState::Open,
            OperationState::Completing,
            None,
        )
        .await
        .unwrap();
    journal
        .transition(
            operation_id,
            OperationState::Completing,
            OperationState::Committed,
            Some(&StoredObjectMeta {
                etag: Some("etag".to_string()),
                version_id: None,
                superseded_version_ids: Vec::new(),
                version_history_complete: true,
            }),
        )
        .await
        .unwrap();
    let storage = ServiceStorage::with_management(
        vec![provider],
        repository.clone(),
        ManagedStreamingMode::Enforce,
        PLACEMENT_VERSION_V1,
    )
    .with_managed_capabilities(Some(managed_test_capabilities()));
    assert_eq!(
        storage
            .reconcile_managed_write_intents(
                journal.clone(),
                managed_test_capabilities(),
                Duration::ZERO,
                10,
            )
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        repository
            .pending_physical_write_intents(10)
            .await
            .unwrap()
            .len(),
        1,
        "another instance must not claim a fresh leased intent"
    );
    repository
        .renew_physical_write_intent(&lease, crate::transaction::unix_time_ms().saturating_sub(1))
        .await
        .unwrap();
    storage
        .reconcile_managed_write_intents(journal, managed_test_capabilities(), Duration::ZERO, 10)
        .await
        .unwrap();
    assert!(
        repository
            .pending_physical_write_intents(10)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        repository
            .physical_versions(
                "tenant",
                &storage.backends[0].id(),
                "bucket",
                "managed/physical",
            )
            .await
            .unwrap()
            .len(),
        1
    );
    server.abort();
}

#[test]
fn managed_authority_rejects_wrong_or_extra_customer_metadata() {
    let mut authority = authority();
    let users = BTreeMap::from([("project".to_string(), "synthetic".to_string())]);
    authority.metadata = crate::transaction::metadata::encode("text/plain", &users).unwrap();
    let mut provider = std::collections::HashMap::from([
        (
            "maskura-generation".to_string(),
            authority.generation.to_string(),
        ),
        ("maskura-sha256".to_string(), authority.digest.clone()),
        ("maskura-size".to_string(), authority.size.to_string()),
        ("project".to_string(), "synthetic".to_string()),
    ]);
    assert!(ServiceStorage::metadata_matches(
        Some(&provider),
        Some("text/plain"),
        None,
        Some(authority.size as i64),
        &authority,
        false
    ));
    assert!(!ServiceStorage::metadata_matches(
        Some(&provider),
        Some("application/json"),
        None,
        Some(authority.size as i64),
        &authority,
        false
    ));
    provider.insert("project".to_string(), "tampered".to_string());
    assert!(!ServiceStorage::metadata_matches(
        Some(&provider),
        Some("text/plain"),
        None,
        Some(authority.size as i64),
        &authority,
        false
    ));
    provider.insert("project".to_string(), "synthetic".to_string());
    provider.insert("extra".to_string(), "unexpected".to_string());
    assert!(!ServiceStorage::metadata_matches(
        Some(&provider),
        Some("text/plain"),
        None,
        Some(authority.size as i64),
        &authority,
        false
    ));
}

#[test]
fn managed_authority_rejects_wrong_representation_encoding() {
    let mut authority = authority();
    let representation = BTreeMap::from([("content-encoding".to_string(), "gzip".to_string())]);
    let users = BTreeMap::from([("content-encoding".to_string(), "customer".to_string())]);
    authority.metadata = crate::transaction::metadata::encode_with_representation(
        "text/plain",
        &representation,
        &users,
    )
    .unwrap();
    let provider = std::collections::HashMap::from([
        (
            "maskura-generation".to_string(),
            authority.generation.to_string(),
        ),
        ("maskura-sha256".to_string(), authority.digest.clone()),
        ("maskura-size".to_string(), authority.size.to_string()),
        ("content-encoding".to_string(), "customer".to_string()),
    ]);
    assert!(ServiceStorage::metadata_matches(
        Some(&provider),
        Some("text/plain"),
        Some("gzip"),
        Some(authority.size as i64),
        &authority,
        false
    ));
    assert!(!ServiceStorage::metadata_matches(
        Some(&provider),
        Some("text/plain"),
        Some("br"),
        Some(authority.size as i64),
        &authority,
        false
    ));
    assert!(!ServiceStorage::metadata_matches(
        Some(&provider),
        Some("text/plain"),
        None,
        Some(authority.size as i64),
        &authority,
        false
    ));
}

#[test]
fn stale_replica_metadata_can_never_match_current_authority() {
    let authority = authority();
    let current = std::collections::HashMap::from([
        (
            "maskura-generation".to_string(),
            authority.generation.to_string(),
        ),
        ("maskura-sha256".to_string(), authority.digest.clone()),
        ("maskura-size".to_string(), authority.size.to_string()),
    ]);
    assert!(ServiceStorage::metadata_matches(
        Some(&current),
        None,
        None,
        Some(authority.size as i64),
        &authority,
        false,
    ));

    let mut stale_generation = current.clone();
    stale_generation.insert(
        "maskura-generation".to_string(),
        uuid::Uuid::now_v7().to_string(),
    );
    assert!(!ServiceStorage::metadata_matches(
        Some(&stale_generation),
        None,
        None,
        Some(authority.size as i64),
        &authority,
        false,
    ));
    let mut stale_digest = current.clone();
    stale_digest.insert("maskura-sha256".to_string(), "old".to_string());
    assert!(!ServiceStorage::metadata_matches(
        Some(&stale_digest),
        None,
        None,
        Some(authority.size as i64),
        &authority,
        false,
    ));
    assert!(!ServiceStorage::metadata_matches(
        Some(&current),
        None,
        None,
        Some(41),
        &authority,
        false,
    ));
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FailurePoint {
    Write,
    Verify,
    Complete,
}

#[derive(Default)]
struct FakeDestinationState {
    pointers: Vec<usize>,
    completion_authorities: Vec<&'static str>,
}

type SharedFakeState = Arc<Mutex<FakeDestinationState>>;
type SharedEvents = Arc<Mutex<Vec<String>>>;
type FakeManagedSink = (
    ManagedReplicatedSink,
    SharedFakeState,
    SharedFakeState,
    SharedEvents,
);

struct FakeDestination {
    label: &'static str,
    failure: Option<FailurePoint>,
    state: SharedFakeState,
    events: SharedEvents,
    lease: Option<crate::managed::PhysicalWriteLease>,
}

impl FakeDestination {
    fn new(
        label: &'static str,
        failure: Option<FailurePoint>,
        events: SharedEvents,
    ) -> (Self, SharedFakeState) {
        let state = Arc::new(Mutex::new(FakeDestinationState::default()));
        (
            Self {
                label,
                failure,
                state: state.clone(),
                events,
                lease: None,
            },
            state,
        )
    }

    fn with_lease(mut self, lease: crate::managed::PhysicalWriteLease) -> Self {
        self.lease = Some(lease);
        self
    }

    fn fail(&self, point: FailurePoint) -> Result<(), TransactionError> {
        if self.failure == Some(point) {
            Err(TransactionError::Publication(format!(
                "scripted {} {point:?} failure",
                self.label
            )))
        } else {
            Ok(())
        }
    }
}

#[async_trait::async_trait]
impl ManagedDestination for FakeDestination {
    fn physical_lease(&self) -> crate::managed::PhysicalWriteLease {
        self.lease
            .clone()
            .unwrap_or(crate::managed::PhysicalWriteLease {
                intent_id: uuid::Uuid::nil(),
                namespace_epoch: 1,
                owner: self.label.to_string(),
                token: uuid::Uuid::nil(),
            })
    }

    async fn write(&mut self, chunk: Bytes) -> Result<(), TransactionError> {
        self.events
            .lock()
            .unwrap()
            .push(format!("{}-write", self.label));
        self.state
            .lock()
            .unwrap()
            .pointers
            .push(chunk.as_ptr() as usize);
        self.fail(FailurePoint::Write)
    }

    async fn verify_output(
        &mut self,
        _expected_size: u64,
        _expected_sha256: &str,
    ) -> Result<(), TransactionError> {
        self.events
            .lock()
            .unwrap()
            .push(format!("{}-verify", self.label));
        self.fail(FailurePoint::Verify)
    }

    async fn complete(
        &mut self,
        authority: &DestinationCommitAuthority,
    ) -> Result<StoredObjectMeta, TransactionError> {
        self.events
            .lock()
            .unwrap()
            .push(format!("{}-complete", self.label));
        self.state
            .lock()
            .unwrap()
            .completion_authorities
            .push(match authority {
                DestinationCommitAuthority::SinglePut => "single-put",
                DestinationCommitAuthority::ClientMultipart(_) => "client-multipart",
            });
        self.fail(FailurePoint::Complete)?;
        // The tests admit physical writes against a versioning-enabled backend
        // (`versioning_capability: Required`), so a successful completion proves
        // exact version history the way a real versioning provider does.
        Ok(StoredObjectMeta {
            etag: Some("fake-etag".to_string()),
            version_id: Some("fake-version".to_string()),
            superseded_version_ids: Vec::new(),
            version_history_complete: true,
        })
    }

    async fn abort(&mut self) -> Result<(), TransactionError> {
        self.events
            .lock()
            .unwrap()
            .push(format!("{}-abort", self.label));
        Ok(())
    }
}

fn fake_managed_sink(
    repository: Arc<InMemoryManagedRepository>,
    logical: LogicalObjectKey,
    expected_cas: Option<u64>,
    primary_failure: Option<FailurePoint>,
    replica_failure: Option<FailurePoint>,
) -> FakeManagedSink {
    let events = Arc::new(Mutex::new(Vec::new()));
    let (primary, primary_state) = FakeDestination::new("primary", primary_failure, events.clone());
    let (replica, replica_state) = FakeDestination::new("replica", replica_failure, events.clone());
    (
        ManagedReplicatedSink {
            repository,
            logical,
            generation: uuid::Uuid::now_v7(),
            placement: Placement {
                version: 1,
                primary_backend_id: "primary".to_string(),
                replica_backend_id: Some("replica".to_string()),
            },
            logical_operation_id: None,
            expected_cas,
            metadata: BTreeMap::from([("content-type".to_string(), "text/plain".to_string())]),
            primary: Box::new(primary),
            replica: Some(Box::new(replica)),
            output: None,
            finished: false,
        },
        primary_state,
        replica_state,
        events,
    )
}

#[tokio::test]
async fn managed_replica_failures_never_block_authoritative_primary() {
    for failure in [
        FailurePoint::Write,
        FailurePoint::Verify,
        FailurePoint::Complete,
    ] {
        let repository = Arc::new(InMemoryManagedRepository::new());
        let logical = LogicalObjectKey::new("tenant", "bucket", &format!("key-{failure:?}"));
        let (mut sink, primary, replica, events) = fake_managed_sink(
            repository.clone(),
            logical.clone(),
            None,
            None,
            Some(failure),
        );
        let chunk = Bytes::from_static(b"abc");
        sink.write(chunk).await.unwrap();
        sink.verify_output(
            3,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        .await
        .unwrap();
        sink.complete(DestinationCommitAuthority::SinglePut)
            .await
            .unwrap();

        assert_eq!(
            primary.lock().unwrap().completion_authorities,
            ["single-put"]
        );
        if failure != FailurePoint::Write && failure != FailurePoint::Verify {
            assert_eq!(
                replica.lock().unwrap().completion_authorities,
                ["single-put"]
            );
        }

        let authority = repository.get(&logical).await.unwrap().unwrap();
        assert_eq!(authority.primary_status, CopyStatus::Ready);
        assert_eq!(authority.replica_status, CopyStatus::RepairPending);
        if failure == FailurePoint::Write {
            assert_eq!(
                primary.lock().unwrap().pointers,
                replica.lock().unwrap().pointers,
                "Bytes sent to primary and replica are shallow clones"
            );
        }
        let events = events.lock().unwrap();
        if let (Some(primary), Some(replica)) = (
            events.iter().position(|event| event == "primary-complete"),
            events.iter().position(|event| event == "replica-complete"),
        ) {
            assert!(primary < replica, "primary completes before replica");
        }
    }
}

#[tokio::test]
async fn managed_sink_rejects_mismatched_multipart_operation_before_propagation() {
    let repository = Arc::new(InMemoryManagedRepository::new());
    let logical = LogicalObjectKey::new("tenant", "bucket", "key");
    let (mut sink, primary, _, _) =
        fake_managed_sink(repository, logical.clone(), None, None, None);
    let expected_operation_id = uuid::Uuid::now_v7();
    sink.logical_operation_id = Some(expected_operation_id);
    sink.write(Bytes::from_static(b"abc")).await.unwrap();
    sink.verify_output(
        3,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    )
    .await
    .unwrap();
    let root = std::env::temp_dir().join(format!(
        "maskura-managed-authority-{}",
        uuid::Uuid::now_v7()
    ));
    let permit_repository = Arc::new(
        FileMultipartRepository::open(root.clone(), StagingQuotaLimits::new(1024, 1024).unwrap())
            .unwrap(),
    );
    let identity = MultipartIdentity {
        tenant_id: logical.tenant_id.clone(),
        credential_policy_id: "policy".to_string(),
        bucket: logical.bucket.clone(),
        key: logical.key.clone(),
        upload_id: uuid::Uuid::now_v7().to_string(),
    };
    let authority = DestinationCommitAuthority::client_multipart(
        permit_repository,
        identity.clone(),
        DestinationCommitPermit {
            upload_id: identity.upload_id,
            completion_fingerprint: "fingerprint".to_string(),
            fencing_token: 1,
            operation_id: uuid::Uuid::now_v7(),
        },
    );

    assert!(matches!(
        sink.complete(authority).await,
        Err(TransactionError::CommitAuthority(_))
    ));
    assert!(primary.lock().unwrap().completion_authorities.is_empty());
    // The launcher cleans its owned TMPDIR after the child exits.
}

#[tokio::test]
async fn managed_primary_failures_and_cas_races_never_publish_stale_data() {
    for failure in [
        FailurePoint::Write,
        FailurePoint::Verify,
        FailurePoint::Complete,
    ] {
        let repository = Arc::new(InMemoryManagedRepository::new());
        let logical = LogicalObjectKey::new("tenant", "bucket", &format!("primary-{failure:?}"));
        let (mut sink, _, _, _) = fake_managed_sink(
            repository.clone(),
            logical.clone(),
            None,
            Some(failure),
            None,
        );
        let write = sink.write(Bytes::from_static(b"abc")).await;
        if failure == FailurePoint::Write {
            assert!(write.is_err());
        } else {
            write.unwrap();
            let verify = sink
                .verify_output(
                    3,
                    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                )
                .await;
            if failure == FailurePoint::Verify {
                assert!(verify.is_err());
            } else {
                verify.unwrap();
                assert!(
                    sink.complete(DestinationCommitAuthority::SinglePut)
                        .await
                        .is_err()
                );
            }
        }
        assert!(repository.get(&logical).await.unwrap().is_none());
    }

    let repository = Arc::new(InMemoryManagedRepository::new());
    let logical = LogicalObjectKey::new("tenant", "bucket", "cas-race");
    let (mut stale, _, _, _) =
        fake_managed_sink(repository.clone(), logical.clone(), None, None, None);
    stale.write(Bytes::from_static(b"abc")).await.unwrap();
    stale
        .verify_output(
            3,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        .await
        .unwrap();
    let mut winner = authority();
    winner.logical = logical.clone();
    repository.publish(winner.clone(), None).await.unwrap();
    assert!(
        stale
            .complete(DestinationCommitAuthority::SinglePut)
            .await
            .is_err()
    );
    assert_eq!(
        repository.get(&logical).await.unwrap().unwrap().generation,
        winner.generation
    );
}

#[test]
fn managed_logical_sink_separates_commit_and_usage_journal_identities() {
    let repository = Arc::new(InMemoryManagedRepository::new());
    let logical = LogicalObjectKey::new("tenant", "bucket", "key");
    let (inner, _, _, _) = fake_managed_sink(repository.clone(), logical, None, None, None);
    let operation_id = uuid::Uuid::now_v7();
    let sink = ManagedLogicalSink {
        inner: Box::new(inner),
        repository,
        operation_id,
        expected_output_size: None,
        expected_output_digest: None,
        usage_recorded: false,
        committed: false,
    };

    assert_eq!(sink.durable_operation_id(), Some(operation_id));
    assert_eq!(sink.usage_journal_operation_id(), None);
}

#[tokio::test]
async fn managed_streaming_put_admission_fails_closed_without_durable_prerequisites() {
    let repository = Arc::new(InMemoryManagedRepository::new());
    let backends = parse_service_backends(
            "b2|managed-primary|account-123|1|https://s3.us-east-005.backblazeb2.com|us-east-005|managed-bucket|key|secret",
        )
        .unwrap();
    let enforce = Arc::new(ServiceStorage::with_management(
        backends,
        repository.clone(),
        ManagedStreamingMode::Enforce,
        PLACEMENT_VERSION_V1,
    ));
    let logical = LogicalObjectKey::new("tenant-streaming-admission", "bucket", "key.json");

    // A non-durable journal fails closed before admission.
    let journal = Arc::new(crate::transaction::InMemoryOperationJournal::new());
    let error = match enforce
        .clone()
        .begin_managed_put_sink(
            journal.clone(),
            managed_test_capabilities(),
            logical.clone(),
            "application/json",
            uuid::Uuid::now_v7(),
            uuid::Uuid::now_v7(),
            crate::transaction::unix_time_ms(),
            1,
            1024,
            None,
            0,
        )
        .await
    {
        Ok(_) => panic!("managed admission unexpectedly succeeded without a durable journal"),
        Err(error) => error,
    };
    assert!(
        error.to_string().contains("durable operation journal"),
        "unexpected admission error: {error}"
    );

    // Off mode fails closed even when every other prerequisite is present.
    let off = Arc::new(ServiceStorage::with_management(
            parse_service_backends(
                "b2|managed-primary|account-123|1|https://s3.us-east-005.backblazeb2.com|us-east-005|managed-bucket|key|secret",
            )
            .unwrap(),
            repository.clone(),
            ManagedStreamingMode::Off,
            PLACEMENT_VERSION_V1,
        ));
    let error = match off
        .begin_managed_put_sink(
            journal,
            managed_test_capabilities(),
            logical,
            "application/json",
            uuid::Uuid::now_v7(),
            uuid::Uuid::now_v7(),
            crate::transaction::unix_time_ms(),
            1,
            1024,
            None,
            0,
        )
        .await
    {
        Ok(_) => panic!("managed admission unexpectedly succeeded in off mode"),
        Err(error) => error,
    };
    assert!(
        error.to_string().contains("mutation"),
        "unexpected admission error: {error}"
    );
}

#[tokio::test]
async fn placement_reconciliation_advances_without_copy_and_deduplicates_repairs() {
    let repository = Arc::new(InMemoryManagedRepository::new());
    let storage = ServiceStorage::with_management(
            parse_service_backends(
                "b2|one|account-1|1|https://s3.example|us-east-1|bucket-one|key|secret;b2|two|account-2|1|https://s3.example|us-east-1|bucket-two|key|secret",
            ).unwrap(),
            repository.clone(),
            ManagedStreamingMode::Enforce,
            2,
        );
    let logical = LogicalObjectKey::new("tenant-placement", "bucket", "ready");
    let desired = storage.placement(&logical).unwrap();
    let ready = ObjectAuthority {
        logical: logical.clone(),
        generation: uuid::Uuid::now_v7(),
        digest: "digest".to_string(),
        size: 3,
        metadata: BTreeMap::new(),
        placement_version: 1,
        primary_backend_id: desired.primary_backend_id.clone(),
        primary_version_id: None,
        replica_backend_id: desired.replica_backend_id.clone(),
        primary_status: CopyStatus::Ready,
        replica_status: if desired.replica_backend_id.is_some() {
            CopyStatus::Ready
        } else {
            CopyStatus::Absent
        },
        tombstone: false,
        cas_version: 0,
        created_at_ms: 0,
        updated_at_ms: 0,
    };
    let ready = repository.publish(ready, None).await.unwrap();
    storage
        .reconcile_authority_placement(&ready, &desired)
        .await
        .unwrap();
    assert_eq!(
        repository
            .get(&logical)
            .await
            .unwrap()
            .unwrap()
            .placement_version,
        2
    );
    assert!(
        repository
            .claim_repairs("no-copy", crate::transaction::unix_time_ms() + 1_000, 10)
            .await
            .unwrap()
            .is_empty()
    );

    let stale = LogicalObjectKey::new("tenant-placement", "bucket", "stale");
    let mut stale_authority = repository.get(&logical).await.unwrap().unwrap();
    stale_authority.logical = stale.clone();
    stale_authority.generation = uuid::Uuid::now_v7();
    stale_authority.placement_version = 1;
    stale_authority.primary_backend_id = "old".to_string();
    stale_authority.replica_backend_id = None;
    stale_authority.primary_status = CopyStatus::Ready;
    stale_authority.replica_status = CopyStatus::Absent;
    let stale_authority = repository.publish(stale_authority, None).await.unwrap();
    storage
        .reconcile_authority_placement(&stale_authority, &storage.placement(&stale).unwrap())
        .await
        .unwrap();
    storage
        .reconcile_authority_placement(&stale_authority, &storage.placement(&stale).unwrap())
        .await
        .unwrap();
    let repairs = repository
        .claim_repairs(
            "deduplicated",
            crate::transaction::unix_time_ms() + 1_000,
            10,
        )
        .await
        .unwrap();
    assert_eq!(repairs.len(), 2, "one leg per desired primary and replica");
}

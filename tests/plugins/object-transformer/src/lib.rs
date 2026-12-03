//! Test-only component for `maskura:plugin/object-transformer`. Exercises
//! host-delivered context, per-call output bounds, failures, and loops.
//! Modes are selected by `config-json`; every mode keeps one thread-local
//! state slot so session isolation is observable.

#[cfg(target_arch = "wasm32")]
mod guest {
    use maskura_plugin_sdk::{ObjectContext, ObjectGuest, ObjectOperation, export_object_plugin};
    use std::cell::RefCell;

    thread_local! {
        static MODE: RefCell<String> = const { RefCell::new(String::new()) };
        static SEED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        static BEGIN_COUNT: RefCell<u32> = const { RefCell::new(0) };
    }

    struct TestObjectTransformer;

    impl ObjectGuest for TestObjectTransformer {
        fn begin(context: ObjectContext) -> Result<Vec<u8>, String> {
            let mode = context.config_json.clone().unwrap_or_default();
            let begin_count = BEGIN_COUNT.with(|count| {
                let value = *count.borrow();
                *count.borrow_mut() = value + 1;
                value
            });
            MODE.with(|slot| *slot.borrow_mut() = mode.clone());
            SEED.with(|slot| *slot.borrow_mut() = context.entropy_seed.clone().unwrap_or_default());
            match mode.as_str() {
                "oversize-begin" => Ok(vec![7; 5_000]),
                "reject-begin" => Err("begin refused".to_string()),
                "read-visible" => match context.operation {
                    ObjectOperation::Read => Ok(b"read".to_vec()),
                    ObjectOperation::Write => Ok(b"write".to_vec()),
                },
                "seed" => {
                    let seed = context
                        .entropy_seed
                        .ok_or_else(|| "no entropy seed delivered".to_string())?;
                    if seed.len() != 32 {
                        return Err(format!("entropy seed must be 32 bytes, got {}", seed.len()));
                    }
                    // Echo the seed back as the "header" to prove the host
                    // delivered the caller's explicit value verbatim.
                    Ok(seed)
                }
                "isolation" => Ok(format!("BEGIN:{begin_count}").into_bytes()),
                _ => Ok(b"OBJHEAD".to_vec()),
            }
        }

        fn update(chunk: Vec<u8>) -> Result<Vec<u8>, String> {
            let mode = MODE.with(|slot| slot.borrow().clone());
            match mode.as_str() {
                "oversize-update" => Ok(vec![9; 100_000]),
                "reject-update" => Err("update refused".to_string()),
                "loop-update" => {
                    // Burn fuel and time inside one call until the host's
                    // per-call fuel or deadline budget trips.
                    let mut acc = 0_u64;
                    loop {
                        acc = acc.wrapping_mul(31).wrapping_add(chunk.len() as u64 + 1);
                        if acc == u64::MAX && chunk.is_empty() {
                            return Ok(vec![]);
                        }
                        std::hint::spin_loop();
                    }
                }
                _ => Ok(chunk),
            }
        }

        fn finish() -> Result<Vec<u8>, String> {
            let mode = MODE.with(|slot| slot.borrow().clone());
            match mode.as_str() {
                "oversize-finish" => Ok(vec![11; 100_000]),
                "reject-finish" => Err("finish refused".to_string()),
                "require-seed" => {
                    let seed = SEED.with(|slot| slot.borrow().clone());
                    if seed.len() != 32 {
                        return Err("seed state lost".to_string());
                    }
                    Ok(b"OBJFIN".to_vec())
                }
                _ => Ok(b"OBJFIN".to_vec()),
            }
        }
    }

    export_object_plugin!(TestObjectTransformer);
}

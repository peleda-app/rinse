//! Every thread `WasmRunner::new` starts runs before it returns, as a worker locks down next.

#[cfg(target_os = "linux")]
#[test]
fn the_ticker_is_running_when_new_returns() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use rinse_wasm::{Backend, WasmRunner};
    use rinse_wasm_fixtures::TEST_WORKER;

    fn tickers() -> usize {
        std::fs::read_dir("/proc/self/task")
            .unwrap()
            .filter_map(|task| std::fs::read_to_string(task.ok()?.path().join("comm")).ok())
            .filter(|comm| comm.trim_end() == "rinse-wasm-tick")
            .count()
    }

    let done = Arc::new(AtomicBool::new(false));
    let cpus = std::thread::available_parallelism().map_or(4, |n| n.get());
    let hogs: Vec<_> = (0..cpus * 4)
        .map(|_| {
            let done = Arc::clone(&done);
            std::thread::spawn(move || {
                while !done.load(Ordering::Relaxed) {
                    std::hint::spin_loop();
                }
            })
        })
        .collect();
    let mut runners = Vec::new();
    let mut seen = Vec::new();
    for _ in 0..8 {
        runners.push(WasmRunner::new(TEST_WORKER, Backend::Native).unwrap());
        seen.push(tickers());
    }
    done.store(true, Ordering::Relaxed);
    for hog in hogs {
        hog.join().unwrap();
    }
    assert_eq!(seen, (1..=8).collect::<Vec<_>>());
}

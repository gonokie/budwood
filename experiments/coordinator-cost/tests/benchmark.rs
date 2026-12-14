//! Runs the benchmark with few rounds: every measurement must finish and
//! report.

use std::process::Command;

#[test]
fn every_measurement_reports() {
    let run = Command::new(env!("CARGO_BIN_EXE_coordinator-cost"))
        .arg("--quick")
        .output()
        .expect("run coordinator-cost");
    let report = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success(),
        "{report}{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let rows: Vec<&str> = report.lines().skip(2).collect();
    // Eight operations, each over four transports.
    assert_eq!(rows.len(), 32, "{report}");
    for row in rows {
        let cells: Vec<&str> = row.split('|').map(str::trim).collect();
        // Empty, operation, transport, three latencies, throughput, empty.
        assert_eq!(cells.len(), 8, "{row}");
        for latency in &cells[3..6] {
            let number = latency.strip_suffix(" µs").expect(row);
            assert!(number.parse::<f64>().is_ok(), "{row}");
        }
        assert!(cells[6].parse::<u64>().is_ok_and(|n| n > 0), "{row}");
    }
}

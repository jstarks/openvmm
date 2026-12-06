// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Diagnostic-only opt-in: build OpenVMM with `strudel-flight-recorder`, set
//! `STRUDEL_FLIGHT_RECORDER` to a power-of-two record capacity and
//! `STRUDEL_FLIGHT_RECORDER_PATH` to an output base path. Fatal stops write
//! `<base>.vp<index>.log` once. VP inspection writes
//! `<base>.vp<index>.inspect.log` once to diagnose nonfatal stalls.
//! Normal execution does not emit history.

use super::Error;
use std::io::Write;
use strudel::Machine;

pub(super) fn enable(core: &mut Machine) -> Result<(), Error> {
    let Some(capacity) = std::env::var_os("STRUDEL_FLIGHT_RECORDER") else {
        return Ok(());
    };
    if std::env::var_os("STRUDEL_FLIGHT_RECORDER_PATH").is_none() {
        return Err(Error::Profile("flight recorder output path is required"));
    }
    let capacity = capacity
        .to_str()
        .and_then(|value| value.parse().ok())
        .ok_or(Error::Profile("invalid flight recorder capacity"))?;
    core.enable_flight_recorder(capacity)
        .map_err(Error::Profile)
}

pub(super) fn dump(core: &Machine, index: u32) {
    dump_to(core, index, "log");
}

pub(super) fn dump_on_inspect(core: &Machine, index: u32) {
    dump_to(core, index, "inspect.log");
}

fn dump_to(core: &Machine, index: u32, suffix: &str) {
    let Some(path) = std::env::var_os("STRUDEL_FLIGHT_RECORDER_PATH") else {
        return;
    };
    let records = core.flight_records();
    if records.is_empty() {
        return;
    }
    let mut path = std::path::PathBuf::from(path);
    path.set_extension(format!("vp{index}.{suffix}"));
    let result = (|| -> std::io::Result<()> {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        let mut file = std::io::BufWriter::new(file);
        writeln!(
            file,
            "# VP {index}: {} successful instructions, stop RIP {:#018x}",
            records.len(),
            core.cpu().rip
        )?;
        for record in &records {
            write!(
                file,
                "{:#018x} id={} captured={:#018x} bytes=",
                record.rip, record.descriptor_id, record.captured_rip
            )?;
            for byte in &record.bytes {
                write!(file, "{byte:02x}")?;
            }
            if let Some((register, value)) = record.result {
                write!(file, " gpr{register}={value:#018x}")?;
            }
            writeln!(file)?;
        }
        file.flush()
    })();
    match result {
        Ok(()) => tracing::warn!(
            ?path,
            records = records.len(),
            "instruction flight recorder dumped"
        ),
        Err(error) => tracing::error!(?path, %error, "failed to dump instruction flight recorder"),
    }
}

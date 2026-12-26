// SPDX-License-Identifier: Apache-2.0
//! `takeout-fixture <out-dir>`: write the kitchen-sink export as two ZIP parts
//! (sidecars split from their media) plus a deliberately missing part 003 gap.

use takeout_import::fixture::{Parts, kitchen_sink};

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(out) = args.next() else {
        eprintln!("usage: takeout-fixture <out-dir> [--scale <entries>]");
        std::process::exit(2);
    };
    if args.next().as_deref() == Some("--scale") {
        let n: usize = args.next().and_then(|s| s.parse().ok()).unwrap_or(200_000);
        let paths = takeout_import::fixture::write_scale_export(std::path::Path::new(&out), n, 6)
            .expect("write");
        for p in paths {
            println!("{}", p.display());
        }
        return;
    }
    let paths = kitchen_sink()
        .write_zips(std::path::Path::new(&out), &Parts::SplitSidecars, "20240101T000000Z")
        .expect("write");
    for p in paths {
        println!("{}", p.display());
    }
}

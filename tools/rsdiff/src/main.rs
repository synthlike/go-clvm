// Line protocol on stdin, one response line per request:
//   ser_br <hex>                         -> back-ref serialization of a plain-serialized node
//   de_br <hex>                          -> "ok <plain hex>" or "err <message>"
//   run <flags> <max_cost> <prog> <env>  -> "ok <cost> <result hex>" or "err <message>"
use clvmr::serde::{node_from_bytes, node_from_bytes_backrefs, node_to_bytes, node_to_bytes_backrefs};
use clvmr::{Allocator, ChiaDialect, ClvmFlags, run_program};
use std::io::{BufRead, Write};

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::BufWriter::new(std::io::stdout());
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        let parts: Vec<&str> = line.split_whitespace().collect();
        let mut a = Allocator::new();
        let resp = match parts[0] {
            "ser_br" => {
                let n = node_from_bytes(&mut a, &hex::decode(parts[1]).unwrap()).unwrap();
                hex::encode(node_to_bytes_backrefs(&a, n).unwrap())
            }
            "de_br" => match node_from_bytes_backrefs(&mut a, &hex::decode(parts[1]).unwrap()) {
                Ok(n) => format!("ok {}", hex::encode(node_to_bytes(&a, n).unwrap())),
                Err(e) => format!("err {e}"),
            },
            "run" => {
                let flags = ClvmFlags::from_bits_truncate(parts[1].parse().unwrap());
                let max_cost: u64 = parts[2].parse().unwrap();
                let prg = node_from_bytes(&mut a, &hex::decode(parts[3]).unwrap()).unwrap();
                let env = node_from_bytes(&mut a, &hex::decode(parts[4]).unwrap()).unwrap();
                let d = ChiaDialect::new(flags);
                match run_program(&mut a, &d, prg, env, max_cost) {
                    Ok(r) => match node_to_bytes(&a, r.1) {
                        Ok(b) => format!("ok {} {}", r.0, hex::encode(b)),
                        Err(e) => format!("err serialize {e}"),
                    },
                    Err(e) => format!("err {e}"),
                }
            }
            _ => panic!("unknown command"),
        };
        writeln!(out, "{resp}").unwrap();
        out.flush().unwrap();
    }
}

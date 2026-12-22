use ark_bn254::Fr;
use ark_ff::PrimeField;
use ed25519_dalek::{Signer, SigningKey};
use ml_dsa::{MlDsa65, SigningKey as MlSigningKey, VerifyingKey as MlVerifyingKey};
use rand::rngs::OsRng;
use rand::{RngCore, SeedableRng};
use sha2::{Digest, Sha256};
use std::time::Instant;

use qswitch_zk::circuit::{
    bind_hash_fr, groth16_prove, groth16_setup, load_pk, pq_pk_commitment_fr,
    proof_to_soroban_json, public_inputs_be_hex, save_pk_vk, seed_commitment_fr, vault_domain_fr,
    Stage3RecoveryCircuit,
};
use qswitch_zk::poseidon2::{fr_from_be_bytes_strict, fr_to_be_bytes, poseidon2_t3_hash_2};

fn usage() -> ! {
    eprintln!(
        "Usage: qswitch-zk <command> [args]\n\
         Commands:\n\
           keygen-pq                                     Generate FIPS-204 ML-DSA-65 keypair + Poseidon2 32B commitment\n\
           sign-pq <seed_hex32> <msg_hex> <ctx_str>      Sign message with ML-DSA-65\n\
           pq-commit <pk_hex1952>                        Compute Poseidon2 commitment of 1952B ML-DSA-65 pubkey\n\
           keygen-ed25519                                Generate Ed25519 keypair\n\
           sign-ed25519 <sk_hex32> <msg_hex>             Sign message with Ed25519\n\
           poseidon2 <a_hex32> <b_hex32>                 Compute Poseidon2_t3(a, b)\n\
           setup-zk <out_dir>                            Generate Groth16 PK/VK + Soroban VK JSON\n\
           prove-recovery <pk_path> <seed_hex32> <salt_hex32> <vault_id> <new_pk_hash_hex32>\n\
           seed-commit <seed_hex32>                      Compute seed commitment\n\
           vault-domain <vault_id>                       Compute vault domain Fr\n\
           nums-canaries                                 Derive provable NUMS Ed25519 canary public key\n\
           build-muxed-w <contract_id> <muxed_id_u64>    Encode CAP-84 W... muxed contract address"
    );
    std::process::exit(1);
}

fn decode_32(s: &str) -> [u8; 32] {
    let b = hex::decode(s.trim_start_matches("0x")).expect("valid hex");
    assert_eq!(b.len(), 32, "expected 32 bytes");
    let mut out = [0u8; 32];
    out.copy_from_slice(&b);
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        usage();
    }

    match args[1].as_str() {
        "keygen-pq" => {
            let mut seed_bytes = [0u8; 32];
            OsRng.fill_bytes(&mut seed_bytes);
            let sk = MlSigningKey::<MlDsa65>::from_seed(&seed_bytes.into());
            let pk_bytes = sk.expanded_key().verifying_key().encode();
            let pk_slice: &[u8] = pk_bytes.as_slice();
            let commit = pq_pk_commitment_fr(pk_slice);
            let out = serde_json::json!({
                "seed_hex": hex::encode(seed_bytes),
                "pk_hex": hex::encode(pk_slice),
                "pk_len": pk_slice.len(),
                "pq_pk_commitment_hex": hex::encode(fr_to_be_bytes(commit)),
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        }
        "sign-pq" => {
            if args.len() < 5 {
                usage();
            }
            let seed = decode_32(&args[2]);
            let msg = hex::decode(args[3].trim_start_matches("0x")).expect("valid msg hex");
            let ctx = args[4].as_bytes();
            let sk = MlSigningKey::<MlDsa65>::from_seed(&seed.into());
            let ek = sk.expanded_key();
            let pk = ek.verifying_key();
            let sig = ek.sign_deterministic(&msg, ctx).expect("ml-dsa-65 sign");
            let pk_bytes = pk.encode();
            let sig_bytes = sig.encode();
            let commit = pq_pk_commitment_fr(pk_bytes.as_slice());
            let out = serde_json::json!({
                "pk_hex": hex::encode(pk_bytes.as_slice()),
                "pk_len": pk_bytes.as_slice().len(),
                "sig_hex": hex::encode(sig_bytes.as_slice()),
                "sig_len": sig_bytes.as_slice().len(),
                "pq_pk_commitment_hex": hex::encode(fr_to_be_bytes(commit)),
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        }
        "pq-commit" => {
            if args.len() < 3 {
                usage();
            }
            let pk = hex::decode(args[2].trim_start_matches("0x")).expect("valid pk hex");
            let commit = pq_pk_commitment_fr(&pk);
            println!("{}", hex::encode(fr_to_be_bytes(commit)));
        }
        "keygen-ed25519" => {
            let mut rng = OsRng;
            let sk = SigningKey::generate(&mut rng);
            let pk = sk.verifying_key();
            let out = serde_json::json!({
                "sk_hex": hex::encode(sk.to_bytes()),
                "pk_hex": hex::encode(pk.to_bytes()),
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        }
        "sign-ed25519" => {
            if args.len() < 4 {
                usage();
            }
            let sk_bytes = decode_32(&args[2]);
            let msg = hex::decode(args[3].trim_start_matches("0x")).expect("valid msg hex");
            let sk = SigningKey::from_bytes(&sk_bytes);
            let sig = sk.sign(&msg);
            let out = serde_json::json!({
                "pk_hex": hex::encode(sk.verifying_key().to_bytes()),
                "sig_hex": hex::encode(sig.to_bytes()),
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        }
        "poseidon2" => {
            if args.len() < 4 {
                usage();
            }
            let a = fr_from_be_bytes_strict(&decode_32(&args[2])).expect("valid Fr a");
            let b = fr_from_be_bytes_strict(&decode_32(&args[3])).expect("valid Fr b");
            println!("{}", hex::encode(fr_to_be_bytes(poseidon2_t3_hash_2(a, b))));
        }
        "seed-commit" => {
            if args.len() < 3 {
                usage();
            }
            let seed = Fr::from_be_bytes_mod_order(&decode_32(&args[2]));
            println!("{}", hex::encode(fr_to_be_bytes(seed_commitment_fr(seed))));
        }
        "vault-domain" => {
            if args.len() < 3 {
                usage();
            }
            let vid: u64 = args[2].parse().expect("valid u64 vault_id");
            println!("{}", hex::encode(fr_to_be_bytes(vault_domain_fr(vid))));
        }
        "setup-zk" => {
            if args.len() < 3 {
                usage();
            }
            let out_dir = &args[2];
            std::fs::create_dir_all(out_dir).expect("mkdir");
            let t0 = Instant::now();
            // Deterministic demo SRS seed — explicitly documented as single-contributor demo setup in Limitations.
            let mut rng = rand::rngs::StdRng::seed_from_u64(0x5153_5749_5443_485f);
            let (pk, vk) = groth16_setup(&mut rng);
            let setup_ms = t0.elapsed().as_millis();
            let pk_path = format!("{out_dir}/stage3.pk.bin");
            let vk_bin = format!("{out_dir}/stage3.vk.bin");
            let vk_json = format!("{out_dir}/stage3.vk.soroban.json");
            save_pk_vk(&pk, &vk, &pk_path, &vk_bin, &vk_json);
            let out = serde_json::json!({
                "setup_ms": setup_ms,
                "pk_path": pk_path,
                "vk_bin": vk_bin,
                "vk_json": vk_json,
                "ic_len": vk.gamma_abc_g1.len(),
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        }
        "prove-recovery" => {
            if args.len() < 7 {
                usage();
            }
            let pk_path = &args[2];
            let seed = Fr::from_be_bytes_mod_order(&decode_32(&args[3]));
            let salt = Fr::from_be_bytes_mod_order(&decode_32(&args[4]));
            let vault_id: u64 = args[5].parse().expect("valid u64 vault_id");
            let new_pk_hash = fr_from_be_bytes_strict(&decode_32(&args[6])).expect("valid Fr new_pk_hash");

            let pk = load_pk(pk_path);
            let circuit = Stage3RecoveryCircuit::new(seed, salt, vault_id, new_pk_hash);
            let t0 = Instant::now();
            let mut rng = OsRng;
            let proof = groth16_prove(&pk, circuit.clone(), &mut rng);
            let prove_ms = t0.elapsed().as_millis();

            let out = serde_json::json!({
                "prove_ms": prove_ms,
                "seed_commitment": hex::encode(fr_to_be_bytes(circuit.seed_commitment)),
                "nullifier": hex::encode(fr_to_be_bytes(circuit.nullifier)),
                "new_pk_hash": hex::encode(fr_to_be_bytes(circuit.new_pk_hash)),
                "bind_hash": hex::encode(fr_to_be_bytes(circuit.bind_hash)),
                "vault_domain": hex::encode(fr_to_be_bytes(circuit.vault_domain)),
                "public_inputs": public_inputs_be_hex(&circuit),
                "proof": proof_to_soroban_json(&proof),
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        }
        "nums-canaries" => {
            // Provably Nothing-Up-My-Sleeve (NUMS) Ed25519 challenge point:
            // First counter >= 0 where SHA-256("QSWITCH-NUMS-ED25519-V1:<counter>")
            // decodes to a valid non-weak compressed Edwards25519 curve point.
            let mut found = None;
            for counter in 0u64..10000 {
                let preimage = format!("QSWITCH-NUMS-ED25519-V1:{counter}");
                let digest = Sha256::digest(preimage.as_bytes());
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&digest);
                if let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&arr) {
                    if !vk.is_weak() {
                        found = Some((preimage, counter, hex::encode(arr)));
                        break;
                    }
                }
            }
            let (preimage, counter, pk_hex) = found.expect("NUMS Ed25519 point found");
            let challenge_msg = "QSWITCH-QDAY-CHALLENGE-ED25519-V1";
            let out = serde_json::json!({
                "ed25519": {
                    "curve_id": 1,
                    "preimage": preimage,
                    "counter": counter,
                    "pk_hex": pk_hex,
                    "challenge_msg_utf8": challenge_msg,
                    "challenge_msg_hex": hex::encode(challenge_msg.as_bytes()),
                    "is_drill": false,
                }
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        }
        "build-muxed-w" => {
            if args.len() < 4 {
                usage();
            }
            let cid = &args[2];
            let id: u64 = args[3].parse().expect("valid u64 muxed id");
            let c = stellar_strkey::Contract::from_string(cid).expect("valid C... contract id");
            let mc = stellar_strkey::MuxedContract {
                contract_id: c.0,
                id,
            };
            let _ = bind_hash_fr;
            let _ = Sha256::new();
            let _ = MlVerifyingKey::<MlDsa65>::encode;
            println!("{}", mc.to_string());
        }
        _ => usage(),
    }
}

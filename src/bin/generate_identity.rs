use decentralized_network::zhtp::crypto::Keypair;
use pqcrypto_traits::sign::PublicKey as _;
use std::fs;
use sha2::{Sha256, Digest};

fn main() {
    println!("🔐 Generating ZH Identity...\n");

    // Generate keypair
    let keypair = Keypair::generate();

    // Export keypair to get access to all keys
    let export = keypair.export_unencrypted();

    // Get public key bytes
    let public_key_bytes = keypair.public.as_bytes();

    // Create a shortened address from public key hash
    let mut hasher = Sha256::new();
    hasher.update(public_key_bytes);
    let hash = hasher.finalize();
    let address = format!("zh{}", hex::encode(&hash[..20])); // 40 hex chars

    // Save full export to file
    let identity_json = serde_json::to_string_pretty(&export).unwrap();
    fs::write("identity.json", &identity_json).expect("Failed to write identity file");

    // Display results
    println!("✅ Identity Generated Successfully!\n");
    println!("📋 Your ZH Address:");
    println!("   {}\n", address);
    println!("🔑 Dilithium Public Key (Base64, first 80 chars):");
    println!("   {}...\n", &export.dilithium_public_b64.chars().take(80).collect::<String>());
    println!("🔑 Kyber Public Key (Base64, first 80 chars):");
    println!("   {}...\n", &export.kyber_public_b64.chars().take(80).collect::<String>());
    println!("💾 Full identity saved to: identity.json");
    println!("\n⚠️  CRITICAL SECURITY WARNING!");
    println!("   identity.json contains UNENCRYPTED private keys!");
    println!("   Keep this file secure and NEVER share it.");
    println!("   Consider encrypting it before storing.\n");

    // Display key sizes
    println!("📊 Key Information:");
    println!("   Dilithium Public Key: {} chars (Base64)", export.dilithium_public_b64.len());
    println!("   Dilithium Secret Key: {} chars (Base64)", export.dilithium_secret_b64.len());
    println!("   Kyber Public Key:     {} chars (Base64)", export.kyber_public_b64.len());
    println!("   Kyber Secret Key:     {} chars (Base64)", export.kyber_secret_b64.len());
    println!("   Algorithm:            CRYSTALS-Dilithium5 + Kyber768 (Post-Quantum)");
    println!("   Created:              {}", export.created_at);
    println!("   Rotation Due:         {}", export.rotation_due);
}

use hmac::{Hmac, KeyInit, Mac};
use crate::sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;
/// P_SHA256 (RFC 5246 §5) writting in place
///
/// Fills `out` with the derived bytes from (secret, seed). 
/// it must be at least 32 bytes and will be overwritten.
pub fn p_sha256(secret: &[u8], seed: &[u8], out: &mut [u8]) {
    // P_HASH(secret, seed) = HMAC_HASH(secret, A(1) + seed) +
    //                        HMAC_HASH(secret, A(2) + seed) +
    //                        HMAC_HASH(secret, A(3) + seed) + ...
    // Where A(n) is defined as:
    //   A(0) = seed
    //   A(n) = HMAC_HASH(secret, A(n-1))
    //   + indicates that the results are appended to previous results.

    let mut a = [0u8; 32]; 
    
    // A(1) = HMAC(secret, A(0)) where A(0) = seed
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(seed);
    let next = mac.finalize().into_bytes();
    a.copy_from_slice(&next);
    
    
    let mut written = 0;
    while written < out.len() {
        // P(n-1) = HMAC(secret, A(n) + seed)
        let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
        mac.update(&a[..]);
        mac.update(seed);
        let block = mac.finalize().into_bytes();

        let to_copy = (out.len() - written).min(32);
        out[written..written + to_copy].copy_from_slice(&block[..to_copy]);
        written += to_copy;

        // Prepare A(n+1) for the next iteration if needed
        if written < out.len() {
            let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
            mac.update(&a[..]);
            let next = mac.finalize().into_bytes();
            a.copy_from_slice(&next);
        }
    }
}

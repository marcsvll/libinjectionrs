// SQL injection blacklist checker - matches C implementation exactly

use super::sqli_data;

/// Check if a fingerprint is blacklisted
/// This matches libinjection_sqli_blacklist from the C version
pub fn is_blacklisted(fingerprint: &str) -> bool {
    // Match the C version: convert v0 fingerprint to v1 format
    // v0: up to 5 chars, mixed case  
    // v1: '0' prefix, up to 5 more chars, upper case
    
    if fingerprint.is_empty() {
        return false;
    }
    
    // The v1 fingerprint: a '0' prefix, then the fingerprint. The table
    // lookup ignores ASCII case, which is the upper-casing C does here.
    let bytes = fingerprint.as_bytes();
    let mut fp2 = [b'0'; 9];
    let Some(room) = fp2.get_mut(1..=bytes.len()) else {
        return false;
    };
    room.copy_from_slice(bytes);

    // Check if this fingerprint exists in the keywords table with type 'F'
    sqli_data::lookup_entry(&fp2[..=bytes.len()]) == Some(crate::sqli::TokenType::Fingerprint)
}

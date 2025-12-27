require "../src/gpgme"

# Example 1: List all public keys
puts "=== Public Keys ==="
GPGME.public_keys.each do |key|
  puts key
  puts "  Fingerprint: #{key.fingerprint}"
  puts "  Can encrypt: #{key.can_encrypt}"
  puts "  Can sign: #{key.can_sign}"
  puts ""
end

# Example 2: List all private keys
puts "\n=== Private Keys ==="
GPGME.private_keys.each do |key|
  puts key
  puts "  Fingerprint: #{key.fingerprint}"
  puts ""
end

# Example 3: Search for specific keys
puts "\n=== Search for a specific key ==="
keys = GPGME.public_keys("example@email.com")
if keys.any?
  puts "Found #{keys.size} key(s) matching 'example@email.com'"
end

# Example 4: Encrypt a message
puts "\n=== Encryption ==="
begin
  plaintext = "Hello, this is a secret message!"
  recipients = ["user@example.com"] # Replace with actual email or key ID

  encrypted = GPGME.encrypt(plaintext, recipients)
  puts "Encrypted message:"
  puts encrypted
rescue GPGME::Error => e
  puts "Encryption failed: #{e.message}"
end

# Example 5: Decrypt a message
puts "\n=== Decryption ==="
begin
  # This assumes you have an encrypted message and the private key
  # encrypted_message = "-----BEGIN PGP MESSAGE-----\n..."
  # decrypted = GPGME.decrypt(encrypted_message)
  # puts "Decrypted message: #{decrypted}"
  puts "(Skipped - requires encrypted message)"
rescue GPGME::Error => e
  puts "Decryption failed: #{e.message}"
end

# Example 6: Using a context for multiple operations
puts "\n=== Using Context ==="
ctx = GPGME::Context.new
ctx.armor = true # Enable ASCII armor output

# List keys using context
public_keys = ctx.public_keys
puts "Found #{public_keys.size} public key(s)"

private_keys = ctx.private_keys
puts "Found #{private_keys.size} private key(s)"

# Example 7: Sign a message
puts "\n=== Signing ==="
begin
  message = "This message is signed"
  signed = GPGME.sign(message)
  puts "Signed message:"
  puts signed
rescue GPGME::Error => e
  puts "Signing failed: #{e.message}"
end

# Example 8: Verify a signature
puts "\n=== Verification ==="
begin
  # signature = "-----BEGIN PGP SIGNED MESSAGE-----\n..."
  # valid = GPGME.verify(signature)
  # puts "Signature valid: #{valid}"
  puts "(Skipped - requires signed message)"
rescue GPGME::Error => e
  puts "Verification failed: #{e.message}"
end

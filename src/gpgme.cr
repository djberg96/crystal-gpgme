require "./gpgme/lib"
require "./gpgme/key"

module GPGME
  VERSION = "0.1.0"

  # Exception raised when a GPGME operation fails
  class Error < Exception
    getter code : LibGPGME::Error

    def initialize(@code : LibGPGME::Error)
      super(String.new(LibGPGME.strerror(code)))
    end
  end

  # Main context for GPGME operations
  class Context
    @ctx : LibGPGME::Context

    def initialize(protocol : LibGPGME::Protocol = LibGPGME::Protocol::OpenPGP)
      # Initialize GPGME library
      LibGPGME.check_version(nil)

      # Create context
      err = LibGPGME.new(out ctx)
      raise Error.new(err) unless err == LibGPGME::Error::NoError
      @ctx = ctx

      # Set protocol
      err = LibGPGME.set_protocol(@ctx, protocol)
      raise Error.new(err) unless err == LibGPGME::Error::NoError
    end

    # Enable or disable ASCII armor for output
    def armor=(value : Bool)
      LibGPGME.set_armor(@ctx, value ? 1 : 0)
    end

    # Check if ASCII armor is enabled
    def armor? : Bool
      LibGPGME.get_armor(@ctx) != 0
    end

    # List all public keys matching the pattern
    # If pattern is nil, lists all keys
    def list_keys(pattern : String? = nil, secret : Bool = false) : Array(Key)
      keys = [] of Key

      pattern_ptr = pattern ? pattern.to_unsafe : Pointer(UInt8).null
      err = LibGPGME.op_keylist_start(@ctx, pattern_ptr, secret ? 1 : 0)
      raise Error.new(err) unless err == LibGPGME::Error::NoError

      loop do
        err = LibGPGME.op_keylist_next(@ctx, out key_ptr)
        break if err == LibGPGME::Error::EOF
        raise Error.new(err) unless err == LibGPGME::Error::NoError

        keys << Key.from_c(key_ptr)
        LibGPGME.key_unref(key_ptr)
      end

      err = LibGPGME.op_keylist_end(@ctx)
      raise Error.new(err) unless err == LibGPGME::Error::NoError

      keys
    end

    # List all public keys
    def public_keys(pattern : String? = nil) : Array(Key)
      list_keys(pattern, secret: false)
    end

    # List all private (secret) keys
    def private_keys(pattern : String? = nil) : Array(Key)
      list_keys(pattern, secret: true)
    end

    # Get a specific key by fingerprint
    def get_key(fingerprint : String, secret : Bool = false) : Key
      err = LibGPGME.get_key(@ctx, fingerprint.to_unsafe, out key_ptr, secret ? 1 : 0)
      raise Error.new(err) unless err == LibGPGME::Error::NoError

      key = Key.from_c(key_ptr)
      LibGPGME.key_unref(key_ptr)
      key
    end

    # Encrypt data for the specified recipients
    # recipients can be fingerprints, key IDs, or email addresses
    def encrypt(plaintext : String | Bytes, recipients : Array(String), armor : Bool = true) : String
      self.armor = armor

      # Convert plaintext to data buffer
      data = plaintext.is_a?(String) ? plaintext.to_slice : plaintext
      err = LibGPGME.data_new_from_mem(out plain_data, data, data.size, 0)
      raise Error.new(err) unless err == LibGPGME::Error::NoError

      # Create output buffer
      err = LibGPGME.data_new(out cipher_data)
      raise Error.new(err) unless err == LibGPGME::Error::NoError

      # Get recipient keys
      recipient_keys = recipients.map do |recipient|
        err = LibGPGME.get_key(@ctx, recipient.to_unsafe, out key_ptr, 0)
        raise Error.new(err) unless err == LibGPGME::Error::NoError
        key_ptr
      end

      # Create null-terminated array of keys
      key_array = Pointer(LibGPGME::KeyStruct*).malloc(recipient_keys.size + 1)
      recipient_keys.each_with_index do |key, i|
        key_array[i] = key
      end
      key_array[recipient_keys.size] = Pointer(LibGPGME::KeyStruct).null

      begin
        # Perform encryption
        err = LibGPGME.op_encrypt(@ctx, key_array, 0_u32, plain_data, cipher_data)
        raise Error.new(err) unless err == LibGPGME::Error::NoError

        # Read encrypted data
        result = read_data(cipher_data)
      ensure
        # Clean up
        LibGPGME.data_release(plain_data)
        LibGPGME.data_release(cipher_data)
        recipient_keys.each { |key| LibGPGME.key_unref(key) }
      end

      result
    end

    # Decrypt data
    def decrypt(ciphertext : String | Bytes) : String
      # Convert ciphertext to data buffer
      data = ciphertext.is_a?(String) ? ciphertext.to_slice : ciphertext
      err = LibGPGME.data_new_from_mem(out cipher_data, data, data.size, 0)
      raise Error.new(err) unless err == LibGPGME::Error::NoError

      # Create output buffer
      err = LibGPGME.data_new(out plain_data)
      raise Error.new(err) unless err == LibGPGME::Error::NoError

      begin
        # Perform decryption
        err = LibGPGME.op_decrypt(@ctx, cipher_data, plain_data)
        raise Error.new(err) unless err == LibGPGME::Error::NoError

        # Read decrypted data
        result = read_data(plain_data)
      ensure
        # Clean up
        LibGPGME.data_release(cipher_data)
        LibGPGME.data_release(plain_data)
      end

      result
    end

    # Sign data
    def sign(plaintext : String | Bytes, mode : LibGPGME::SigMode = LibGPGME::SigMode::Clear, armor : Bool = true) : String
      self.armor = armor

      # Convert plaintext to data buffer
      data = plaintext.is_a?(String) ? plaintext.to_slice : plaintext
      err = LibGPGME.data_new_from_mem(out plain_data, data, data.size, 0)
      raise Error.new(err) unless err == LibGPGME::Error::NoError

      # Create output buffer
      err = LibGPGME.data_new(out sig_data)
      raise Error.new(err) unless err == LibGPGME::Error::NoError

      begin
        # Perform signing
        err = LibGPGME.op_sign(@ctx, plain_data, sig_data, mode)
        raise Error.new(err) unless err == LibGPGME::Error::NoError

        # Read signature
        result = read_data(sig_data)
      ensure
        # Clean up
        LibGPGME.data_release(plain_data)
        LibGPGME.data_release(sig_data)
      end

      result
    end

    # Verify a signature
    def verify(signature : String | Bytes, signed_text : String | Bytes? = nil) : Bool
      # Convert signature to data buffer
      sig_data_slice = signature.is_a?(String) ? signature.to_slice : signature
      err = LibGPGME.data_new_from_mem(out sig_data, sig_data_slice, sig_data_slice.size, 0)
      raise Error.new(err) unless err == LibGPGME::Error::NoError

      # Create signed text buffer if provided (for detached signatures)
      if signed_text
        text_slice = signed_text.is_a?(String) ? signed_text.to_slice : signed_text
        err = LibGPGME.data_new_from_mem(out text_data, text_slice, text_slice.size, 0)
        raise Error.new(err) unless err == LibGPGME::Error::NoError
      else
        text_data = Pointer(Void).null
      end

      # Create plaintext output buffer
      err = LibGPGME.data_new(out plain_data)
      raise Error.new(err) unless err == LibGPGME::Error::NoError

      begin
        # Perform verification
        err = LibGPGME.op_verify(@ctx, sig_data, text_data, plain_data)
        return err == LibGPGME::Error::NoError
      ensure
        # Clean up
        LibGPGME.data_release(sig_data)
        LibGPGME.data_release(text_data) if text_data
        LibGPGME.data_release(plain_data)
      end
    end

    # Read all data from a data buffer
    private def read_data(data : LibGPGME::Data) : String
      # Seek to beginning
      LibGPGME.data_seek(data, 0, 0)

      # Read in chunks
      buffer = Bytes.new(4096)
      result = IO::Memory.new

      loop do
        bytes_read = LibGPGME.data_read(data, buffer, buffer.size)
        break if bytes_read <= 0
        result.write(buffer[0, bytes_read])
      end

      result.to_s
    end

    def finalize
      LibGPGME.release(@ctx)
    end
  end

  # Convenience class methods for simple operations
  def self.public_keys(pattern : String? = nil) : Array(Key)
    ctx = Context.new
    ctx.public_keys(pattern)
  end

  def self.private_keys(pattern : String? = nil) : Array(Key)
    ctx = Context.new
    ctx.private_keys(pattern)
  end

  def self.encrypt(plaintext : String | Bytes, recipients : Array(String), armor : Bool = true) : String
    ctx = Context.new
    ctx.encrypt(plaintext, recipients, armor)
  end

  def self.decrypt(ciphertext : String | Bytes) : String
    ctx = Context.new
    ctx.decrypt(ciphertext)
  end

  def self.sign(plaintext : String | Bytes, mode : LibGPGME::SigMode = LibGPGME::SigMode::Clear, armor : Bool = true) : String
    ctx = Context.new
    ctx.sign(plaintext, mode, armor)
  end

  def self.verify(signature : String | Bytes, signed_text : String | Bytes? = nil) : Bool
    ctx = Context.new
    ctx.verify(signature, signed_text)
  end
end

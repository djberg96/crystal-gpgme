require "./lib"

module GPGME
  # Represents a GPG key with its metadata
  class Key
    getter fingerprint : String
    getter keyid : String
    getter can_encrypt : Bool
    getter can_sign : Bool
    getter can_certify : Bool
    getter can_authenticate : Bool
    getter is_secret : Bool
    getter is_expired : Bool
    getter is_revoked : Bool
    getter is_disabled : Bool
    getter is_invalid : Bool
    getter user_ids : Array(UserID)
    getter subkeys : Array(SubKey)

    def initialize(@fingerprint, @keyid, @can_encrypt, @can_sign, @can_certify,
                   @can_authenticate, @is_secret, @is_expired, @is_revoked,
                   @is_disabled, @is_invalid, @user_ids, @subkeys)
    end

    # Returns the primary user ID (name and email)
    def primary_uid : UserID?
      @user_ids.first?
    end

    # Returns the primary email address
    def email : String?
      primary_uid.try(&.email)
    end

    # Returns the primary name
    def name : String?
      primary_uid.try(&.name)
    end

    def to_s(io : IO)
      io << "Key[#{@keyid}] "
      if uid = primary_uid
        io << uid.name
        io << " <" << uid.email << ">" if uid.email
      end
      io << " (secret)" if @is_secret
    end

    protected def self.from_c(key_ptr : LibGPGME::KeyStruct*) : Key
      key = key_ptr.value

      # Get fingerprint
      fingerprint = if key.fpr
                      String.new(key.fpr)
                    elsif key.subkeys
                      subkey = key.subkeys.value
                      subkey.fpr ? String.new(subkey.fpr) : ""
                    else
                      ""
                    end

      # Get keyid
      keyid = if key.subkeys
                subkey = key.subkeys.value
                subkey.keyid ? String.new(subkey.keyid) : ""
              else
                ""
              end

      # Collect user IDs
      user_ids = [] of UserID
      uid_ptr = key.uids
      while uid_ptr
        uid = uid_ptr.value
        user_ids << UserID.new(
          name: uid.name ? String.new(uid.name) : nil,
          email: uid.email ? String.new(uid.email) : nil,
          comment: uid.comment ? String.new(uid.comment) : nil,
          uid: uid.uid ? String.new(uid.uid) : ""
        )
        uid_ptr = uid.next
      end

      # Collect subkeys
      subkeys = [] of SubKey
      subkey_ptr = key.subkeys
      while subkey_ptr
        subkey = subkey_ptr.value
        subkeys << SubKey.new(
          fingerprint: subkey.fpr ? String.new(subkey.fpr) : "",
          keyid: subkey.keyid ? String.new(subkey.keyid) : "",
          can_encrypt: subkey.can_encrypt != 0,
          can_sign: subkey.can_sign != 0,
          can_certify: subkey.can_certify != 0,
          can_authenticate: subkey.can_authenticate != 0
        )
        subkey_ptr = subkey.next
      end

      Key.new(
        fingerprint: fingerprint,
        keyid: keyid,
        can_encrypt: key.can_encrypt != 0,
        can_sign: key.can_sign != 0,
        can_certify: key.can_certify != 0,
        can_authenticate: key.can_authenticate != 0,
        is_secret: key.secret != 0,
        is_expired: key.expired != 0,
        is_revoked: key.revoked != 0,
        is_disabled: key.disabled != 0,
        is_invalid: key.invalid != 0,
        user_ids: user_ids,
        subkeys: subkeys
      )
    end
  end

  # Represents a user ID associated with a key
  class UserID
    getter name : String?
    getter email : String?
    getter comment : String?
    getter uid : String

    def initialize(@name, @email, @comment, @uid)
    end

    def to_s(io : IO)
      io << @name if @name
      if @email
        io << " <" << @email << ">"
      end
      if @comment
        io << " (" << @comment << ")"
      end
    end
  end

  # Represents a subkey
  class SubKey
    getter fingerprint : String
    getter keyid : String
    getter can_encrypt : Bool
    getter can_sign : Bool
    getter can_certify : Bool
    getter can_authenticate : Bool

    def initialize(@fingerprint, @keyid, @can_encrypt, @can_sign,
                   @can_certify, @can_authenticate)
    end
  end
end

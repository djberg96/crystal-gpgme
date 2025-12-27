@[Link("gpgme")]
lib LibGPGME
  alias Context = Void*
  alias Data = Void*
  alias Key = Void*
  alias Engine = Void*

  enum Protocol
    OpenPGP  = 0
    CMS      = 1
    GPGCONF  = 2
    ASSUAN   = 3
    G13      = 4
    UISERVER = 5
    SPAWN    = 6
    DEFAULT  = 254
    UNKNOWN  = 255
  end

  enum Error
    NoError            =      0
    General            =      1
    UnknownPacket      =      2
    UnknownVersion     =      3
    PubkeyAlgo         =      4
    DigestAlgo         =      5
    BadSignature       =      6
    NoPublicKey        =      7
    ChecksumError      =      8
    BadPassphrase      =      9
    CipherAlgo         =     10
    Keyring            =     11
    TruncatedKey       =     12
    InvalidKey         =     13
    NoUserID           =     14
    NoSecretKey        =     15
    WrongKeyUsage      =     16
    CertRevoked        =     17
    CertExpired        =     18
    NoCRLKnown         =     19
    CRLTooOld          =     20
    LineTooLong        =     21
    NotTrusted         =     22
    Canceled           =     23
    BadCert            =     24
    ConflictingValues  =     25
    NoCRLAvailable     =     26
    BadCRL             =     27
    BadPublicKey       =     28
    BadSecretKey       =     29
    ReadError          =     30
    WriteError         =     31
    EOF                = 0x4000
    DecryptFailed      = 0x4001
    BadArmor           = 0x4002
  end

  enum Validity
    Unknown   = 0
    Undefined = 1
    Never     = 2
    Marginal  = 3
    Full      = 4
    Ultimate  = 5
  end

  enum SigMode
    Normal = 0
    Detach = 1
    Clear  = 2
  end

  struct KeySig
    next : KeySig*
    revoked : Int32
    expired : Int32
    invalid : Int32
    exportable : Int32
    pubkey_algo : Int32
    keyid : UInt8*
    timestamp : Int64
    expires : Int64
    status : Error
    uid : UInt8*
    name : UInt8*
    email : UInt8*
    comment : UInt8*
    sig_class : UInt32
    notations : Void*
  end

  struct UserID
    next : UserID*
    revoked : Int32
    invalid : Int32
    validity : Validity
    signatures : KeySig*
    name : UInt8*
    email : UInt8*
    comment : UInt8*
    uid : UInt8*
    address : UInt8*
    tofu : Void*
    last_update : UInt64
  end

  struct SubKey
    next : SubKey*
    revoked : Int32
    expired : Int32
    disabled : Int32
    invalid : Int32
    can_encrypt : Int32
    can_sign : Int32
    can_certify : Int32
    can_authenticate : Int32
    is_qualified : Int32
    is_cardkey : Int32
    is_de_vs : Int32
    secret : Int32
    pubkey_algo : Int32
    length : UInt32
    keyid : UInt8*
    card_number : UInt8*
    fpr : UInt8*
    timestamp : Int64
    expires : Int64
    curve : UInt8*
    keygrip : UInt8*
  end

  struct KeyStruct
    refs : UInt32
    revoked : Int32
    expired : Int32
    disabled : Int32
    invalid : Int32
    can_encrypt : Int32
    can_sign : Int32
    can_certify : Int32
    can_authenticate : Int32
    is_qualified : Int32
    secret : Int32
    protocol : Protocol
    issuer_serial : UInt8*
    issuer_name : UInt8*
    chain_id : UInt8*
    owner_trust : Validity
    subkeys : SubKey*
    uids : UserID*
    last_update : UInt64
    origin : UInt32
    fpr : UInt8*
    keylist_mode : UInt32
  end

  # Core functions
  fun check_version = gpgme_check_version(req_version : UInt8*) : UInt8*
  fun new = gpgme_new(ctx : Context*) : Error
  fun release = gpgme_release(ctx : Context)
  fun set_protocol = gpgme_set_protocol(ctx : Context, proto : Protocol) : Error
  fun get_protocol = gpgme_get_protocol(ctx : Context) : Protocol
  fun set_armor = gpgme_set_armor(ctx : Context, yes : Int32)
  fun get_armor = gpgme_get_armor(ctx : Context) : Int32

  # Data buffer functions
  fun data_new = gpgme_data_new(dh : Data*) : Error
  fun data_new_from_mem = gpgme_data_new_from_mem(dh : Data*, buffer : UInt8*, size : LibC::SizeT, copy : Int32) : Error
  fun data_release = gpgme_data_release(dh : Data)
  fun data_read = gpgme_data_read(dh : Data, buffer : UInt8*, length : LibC::SizeT) : LibC::SSizeT
  fun data_write = gpgme_data_write(dh : Data, buffer : UInt8*, length : LibC::SizeT) : LibC::SSizeT
  fun data_seek = gpgme_data_seek(dh : Data, offset : Int64, whence : Int32) : Int64

  # Key management
  fun op_keylist_start = gpgme_op_keylist_start(ctx : Context, pattern : UInt8*, secret_only : Int32) : Error
  fun op_keylist_next = gpgme_op_keylist_next(ctx : Context, key : KeyStruct**) : Error
  fun op_keylist_end = gpgme_op_keylist_end(ctx : Context) : Error
  fun key_ref = gpgme_key_ref(key : KeyStruct*)
  fun key_unref = gpgme_key_unref(key : KeyStruct*)
  fun get_key = gpgme_get_key(ctx : Context, fpr : UInt8*, key : KeyStruct**, secret : Int32) : Error

  # Encryption/Decryption
  fun op_encrypt = gpgme_op_encrypt(ctx : Context, recp : KeyStruct**, flags : UInt32, plain : Data, cipher : Data) : Error
  fun op_decrypt = gpgme_op_decrypt(ctx : Context, cipher : Data, plain : Data) : Error
  fun op_decrypt_verify = gpgme_op_decrypt_verify(ctx : Context, cipher : Data, plain : Data) : Error

  # Signing/Verification
  fun op_sign = gpgme_op_sign(ctx : Context, plain : Data, sig : Data, mode : SigMode) : Error
  fun op_verify = gpgme_op_verify(ctx : Context, sig : Data, signed_text : Data, plaintext : Data) : Error

  # Error handling
  fun strerror = gpgme_strerror(err : Error) : UInt8*
  fun err_code = gpgme_err_code(err : Error) : Error
  fun err_source = gpgme_err_source(err : Error) : Int32
end

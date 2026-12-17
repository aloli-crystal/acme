require "openssl"

# Compléments aux liaisons libcrypto de la bibliothèque standard.
#
# Seules figurent ici les fonctions qui existent comme *symboles* (et non comme
# macros C) dans OpenSSL 1.1.1, 3.x et 4.x, sous un nom inchangé. Sont donc
# évitées, par exemple :
#
# * `EVP_EC_gen` et `BIO_get_mem_data`, qui sont des macros ;
# * `EVP_PKEY_CTX_set_ec_paramgen_curve_nid`, macro avant OpenSSL 3 ;
# * `EVP_PKEY_base_id`, renommée `EVP_PKEY_get_base_id` dans OpenSSL 3 ;
# * toutes les fonctions `EC_KEY_*`, dépréciées depuis OpenSSL 3.
#
# Crystal refuse deux déclarations du même symbole C avec des types différents :
# les noms et signatures communs sont ceux du shard `jose`.
lib LibCrypto
  {% unless LibCrypto.has_constant?(:EvpPKey) %}
    type EvpPKey = Void*
  {% end %}
  {% unless LibCrypto.has_constant?(:EvpPkeyCtx) %}
    type EvpPkeyCtx = Void*
  {% end %}
  {% unless LibCrypto.has_constant?(:Bignum) %}
    type Bignum = Void*
  {% end %}
  type EcdsaSig = Void*
  type X509Req = Void*

  # Renvoie la longueur de la phrase secrète, ou -1 pour abandonner.
  alias PemPasswordCallback = (Char*, Int, Int, Void*) -> Int

  # Numéro d'algorithme `EVP_PKEY_EC`, égal à `NID_X9_62_id_ecPublicKey`.
  EVP_PKEY_EC = 408
  # Commande de `BIO_ctrl` derrière la macro `BIO_get_mem_data`.
  BIO_CTRL_INFO = 3

  fun err_clear_error = ERR_clear_error

  # Clés
  fun evp_pkey_free = EVP_PKEY_free(pkey : EvpPKey)
  fun evp_pkey_ctx_new = EVP_PKEY_CTX_new(pkey : EvpPKey, e : Void*) : EvpPkeyCtx
  fun evp_pkey_ctx_new_id = EVP_PKEY_CTX_new_id(id : Int, e : Void*) : EvpPkeyCtx
  fun evp_pkey_ctx_free = EVP_PKEY_CTX_free(ctx : EvpPkeyCtx)
  fun evp_pkey_ctx_ctrl_str = EVP_PKEY_CTX_ctrl_str(ctx : EvpPkeyCtx, type : Char*, value : Char*) : Int
  fun evp_pkey_keygen_init = EVP_PKEY_keygen_init(ctx : EvpPkeyCtx) : Int
  fun evp_pkey_keygen = EVP_PKEY_keygen(ctx : EvpPkeyCtx, ppkey : EvpPKey*) : Int
  fun evp_pkey_check = EVP_PKEY_check(ctx : EvpPkeyCtx) : Int
  fun i2d_pubkey = i2d_PUBKEY(a : EvpPKey, pp : UInt8**) : Int

  # PEM
  # Déjà dans la bibliothèque standard depuis Crystal 1.20, avec cette signature.
  fun BIO_ctrl(bio : Bio*, cmd : Int, larg : Long, parg : Void*) : Long
  fun bio_s_mem = BIO_s_mem : BioMethod*
  fun bio_new_mem_buf = BIO_new_mem_buf(buf : Void*, len : Int) : Bio*
  fun pem_read_bio_private_key = PEM_read_bio_PrivateKey(bp : Bio*, x : EvpPKey*, cb : PemPasswordCallback, u : Void*) : EvpPKey
  fun pem_write_bio_private_key = PEM_write_bio_PrivateKey(bp : Bio*, x : EvpPKey, enc : EVP_CIPHER, kstr : UInt8*, klen : Int, cb : PemPasswordCallback, u : Void*) : Int

  # Signature
  fun evp_digestsigninit = EVP_DigestSignInit(ctx : EVP_MD_CTX, pctx : Void*, type : EVP_MD, e : Void*, pkey : EvpPKey) : Int
  fun evp_digestsign = EVP_DigestSign(ctx : EVP_MD_CTX, sigret : UInt8*, siglen : LibC::SizeT*, tbs : UInt8*, tbslen : LibC::SizeT) : Int
  fun d2i_ecdsa_sig = d2i_ECDSA_SIG(sig : EcdsaSig*, pp : UInt8**, len : Long) : EcdsaSig
  fun ecdsa_sig_free = ECDSA_SIG_free(sig : EcdsaSig)
  fun ecdsa_sig_get0 = ECDSA_SIG_get0(sig : EcdsaSig, pr : Bignum*, ps : Bignum*)
  fun bn_bn2binpad = BN_bn2binpad(a : Bignum, to : UInt8*, tolen : Int) : Int

  # CSR
  fun x509_req_new = X509_REQ_new : X509Req
  fun x509_req_free = X509_REQ_free(req : X509Req)
  fun x509_req_set_version = X509_REQ_set_version(req : X509Req, version : Long) : Int
  fun x509_req_set_pubkey = X509_REQ_set_pubkey(req : X509Req, pkey : EvpPKey) : Int
  fun x509_req_add_extensions = X509_REQ_add_extensions(req : X509Req, exts : Void*) : Int
  fun x509_req_sign = X509_REQ_sign(req : X509Req, pkey : EvpPKey, md : EVP_MD) : Int
  fun i2d_x509_req = i2d_X509_REQ(a : X509Req, pp : UInt8**) : Int

  # Les piles ont des noms différents dans LibreSSL (même test que la
  # bibliothèque standard pour `sk_free`).
  {% if LibCrypto::OPENSSL_VERSION != "0.0.0" %}
    fun sk_new_null = OPENSSL_sk_new_null : Void*
    fun sk_push = OPENSSL_sk_push(st : Void*, data : Void*) : Int
  {% else %}
    fun sk_new_null : Void*
    fun sk_push(st : Void*, data : Void*) : Int
  {% end %}
end

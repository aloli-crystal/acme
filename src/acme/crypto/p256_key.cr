require "base64"

module Acme
  module Crypto
    # Clé ECDSA P-256, signée avec SHA-256 : "ES256" (RFC 7518, section 3.4).
    class P256Key < Key
      # Longueur d'une coordonnée, de r et de s.
      FIELD_SIZE = 32

      # Début du SubjectPublicKeyInfo DER d'une clé P-256 à point non compressé
      # (RFC 5480, section 2) : id-ecPublicKey, courbe nommée secp256r1, puis
      # une chaîne de bits qui commence par l'octet 0x04. X et Y suivent.
      #
      # Comparer ce préfixe vérifie d'un coup le type de clé, la courbe et la
      # forme du point, sans fonction propre à une version d'OpenSSL.
      SPKI_PREFIX = Bytes[
        0x30, 0x59, 0x30, 0x13,
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        0x03, 0x42, 0x00, 0x04, read_only: true]

      # Majorant de la signature DER : deux entiers de 33 octets et leurs
      # en-têtes, soit 72 octets.
      private MAX_DER_SIGNATURE_SIZE = 72

      # *point* est `X || Y`, 64 octets. Voir `adopt`.
      protected def initialize(@pkey : LibCrypto::EvpPKey, @point : Bytes)
      end

      # Prend possession de *pkey* : elle est libérée avec l'objet renvoyé, ou
      # tout de suite si elle est refusée.
      protected def self.adopt(pkey : LibCrypto::EvpPKey) : Key
        begin
          point = public_point(pkey)
          check(pkey)
        rescue error
          LibCrypto.evp_pkey_free(pkey)
          raise error
        end
        new(pkey, point)
      end

      def finalize
        LibCrypto.evp_pkey_free(@pkey)
      end

      # La clé est immuable. Une copie superficielle libérerait deux fois la
      # même clé libcrypto.
      def dup : self
        self
      end

      # :ditto:
      def clone : self
        self
      end

      def self.generate : Key
        Crypto.with_clean_error_queue do
          ctx = LibCrypto.evp_pkey_ctx_new_id(LibCrypto::EVP_PKEY_EC, nil)
          Crypto.fail!("EVP_PKEY_CTX_new_id") if ctx.null?
          pkey = Pointer(Void).null.unsafe_as(LibCrypto::EvpPKey)
          begin
            Crypto.fail!("EVP_PKEY_keygen_init") unless LibCrypto.evp_pkey_keygen_init(ctx) == 1
            unless LibCrypto.evp_pkey_ctx_ctrl_str(ctx, "ec_paramgen_curve", "prime256v1") == 1 &&
                   LibCrypto.evp_pkey_ctx_ctrl_str(ctx, "ec_param_enc", "named_curve") == 1
              Crypto.fail!("EVP_PKEY_CTX_ctrl_str")
            end
            Crypto.fail!("EVP_PKEY_keygen") unless LibCrypto.evp_pkey_keygen(ctx, pointerof(pkey)) == 1
          ensure
            LibCrypto.evp_pkey_ctx_free(ctx)
          end
          adopt(pkey)
        end
      end

      def self.from_pem(pem : String) : Key
        Crypto.with_clean_error_queue do
          bio = LibCrypto.bio_new_mem_buf(pem.to_unsafe.as(Void*), pem.bytesize)
          Crypto.fail!("BIO_new_mem_buf") if bio.null?

          # Sans fonction de rappel, libcrypto ouvrirait une invite sur le
          # terminal. Celle-ci abandonne et note qu'une phrase était demandée.
          passphrase_asked = false
          refuse = LibCrypto::PemPasswordCallback.new do |_buffer, _size, _writing, asked|
            asked.as(Bool*).value = true
            -1
          end
          pkey = LibCrypto.pem_read_bio_private_key(bio, nil, refuse, pointerof(passphrase_asked).as(Void*))
          LibCrypto.BIO_free(bio)

          if pkey.null?
            raise Error.new(passphrase_asked ? "encryptedKey" : "invalidKey")
          end
          adopt(pkey)
        end
      end

      def to_pem : String
        Crypto.with_clean_error_queue do
          bio = LibCrypto.BIO_new(LibCrypto.bio_s_mem)
          Crypto.fail!("BIO_new") if bio.null?
          begin
            # Pas de chiffrement : la fonction de rappel n'est jamais appelée.
            unless LibCrypto.pem_write_bio_private_key(bio, @pkey, nil, nil, 0, nil, nil) == 1
              Crypto.fail!("PEM_write_bio_PrivateKey")
            end
            Crypto.keep_alive(self)
            data = Pointer(UInt8).null
            size = LibCrypto.BIO_ctrl(bio, LibCrypto::BIO_CTRL_INFO, 0, pointerof(data).as(Void*))
            Crypto.fail!("BIO_ctrl") if size <= 0 || data.null?
            String.new(data, size)
          ensure
            # Un BIO mémoire efface son contenu avant de le libérer.
            LibCrypto.BIO_free(bio)
          end
        end
      end

      def jws_algorithm : String
        "ES256"
      end

      def public_jwk : Hash(String, String)
        {
          "crv" => "P-256",
          "kty" => "EC",
          "x"   => Base64.urlsafe_encode(@point[0, FIELD_SIZE], padding: false),
          "y"   => Base64.urlsafe_encode(@point[FIELD_SIZE, FIELD_SIZE], padding: false),
        }
      end

      # Renvoie r puis s, 32 octets chacun (RFC 7518, section 3.4).
      def sign(data : Bytes) : Bytes
        Crypto.with_clean_error_queue do
          ctx = LibCrypto.evp_md_ctx_new
          Crypto.fail!("EVP_MD_CTX_new") if ctx.null?
          begin
            unless LibCrypto.evp_digestsigninit(ctx, nil, LibCrypto.evp_sha256, nil, @pkey) == 1
              Crypto.fail!("EVP_DigestSignInit")
            end
            der = uninitialized UInt8[MAX_DER_SIGNATURE_SIZE]
            size = LibC::SizeT.new(MAX_DER_SIGNATURE_SIZE)
            unless LibCrypto.evp_digestsign(ctx, der.to_unsafe, pointerof(size), data.to_unsafe, LibC::SizeT.new(data.size)) == 1
              Crypto.fail!("EVP_DigestSign")
            end
            Crypto.keep_alive(self)
            P256Key.raw_signature(der.to_slice[0, size])
          ensure
            LibCrypto.evp_md_ctx_free(ctx)
          end
        end
      end

      # :nodoc:
      def evp_pkey : LibCrypto::EvpPKey
        @pkey
      end

      # :nodoc:
      #
      # Convertit une signature ECDSA du DER (`SEQUENCE { r, s }`) vers `r || s`.
      # `BN_bn2binpad` rétablit les zéros de tête que le DER supprime.
      def self.raw_signature(der : Bytes) : Bytes
        Crypto.with_clean_error_queue do
          # `d2i` avance le pointeur reçu : lui donner une copie.
          cursor = der.to_unsafe
          signature = LibCrypto.d2i_ecdsa_sig(nil, pointerof(cursor), der.size)
          Crypto.fail!("d2i_ECDSA_SIG") if signature.null?
          begin
            # `get0` : r et s appartiennent à `signature`.
            r = Pointer(Void).null.unsafe_as(LibCrypto::Bignum)
            s = Pointer(Void).null.unsafe_as(LibCrypto::Bignum)
            LibCrypto.ecdsa_sig_get0(signature, pointerof(r), pointerof(s))
            raw = Bytes.new(2 * FIELD_SIZE)
            unless LibCrypto.bn_bn2binpad(r, raw.to_unsafe, FIELD_SIZE) == FIELD_SIZE &&
                   LibCrypto.bn_bn2binpad(s, raw.to_unsafe + FIELD_SIZE, FIELD_SIZE) == FIELD_SIZE
              Crypto.fail!("BN_bn2binpad")
            end
            raw
          ensure
            LibCrypto.ecdsa_sig_free(signature)
          end
        end
      end

      # Renvoie `X || Y`, ou lève `unsupportedKey` si ce n'est pas une clé P-256.
      protected def self.public_point(pkey : LibCrypto::EvpPKey) : Bytes
        size = LibCrypto.i2d_pubkey(pkey, nil)
        raise Error.new("unsupportedKey") unless size == SPKI_PREFIX.size + 2 * FIELD_SIZE

        der = Bytes.new(size)
        cursor = der.to_unsafe
        Crypto.fail!("i2d_PUBKEY") unless LibCrypto.i2d_pubkey(pkey, pointerof(cursor)) == size
        raise Error.new("unsupportedKey") unless der[0, SPKI_PREFIX.size] == SPKI_PREFIX
        der + SPKI_PREFIX.size
      end

      # Lève `invalidKey` si la clé n'a pas de partie privée, ou si ses parties
      # publique et privée ne vont pas ensemble.
      protected def self.check(pkey : LibCrypto::EvpPKey) : Nil
        ctx = LibCrypto.evp_pkey_ctx_new(pkey, nil)
        Crypto.fail!("EVP_PKEY_CTX_new") if ctx.null?
        valid = LibCrypto.evp_pkey_check(ctx) == 1
        LibCrypto.evp_pkey_ctx_free(ctx)
        raise Error.new("invalidKey") unless valid
      end
    end
  end
end

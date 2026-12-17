require "base64"
require "openssl"

# Lecture des certificats X.509. Mêmes règles que `lib_crypto.cr`.
lib LibCrypto
  fun x509_get_issuer_name = X509_get_issuer_name(a : X509) : X509_NAME
  fun x509_get0_not_before = X509_get0_notBefore(x : X509) : ASN1_STRING
  fun x509_get0_not_after = X509_get0_notAfter(x : X509) : ASN1_STRING
  fun x509_get_pubkey = X509_get_pubkey(x : X509) : EvpPKey
  # Déjà dans la bibliothèque standard pour certaines versions, avec cette
  # signature.
  fun asn1_string_get0_data = ASN1_STRING_get0_data(x : ASN1_STRING) : Char*
end

module Acme
  module Crypto
    # Certificat X.509, en lecture seule.
    #
    # Les champs sont extraits sans vérifier la signature ni la confiance : c'est
    # le rôle de l'autorité et de ceux qui utiliseront le certificat.
    class Certificate
      # Certificat au format DER.
      getter der : Bytes
      getter not_before : Time
      getter not_after : Time
      # Nom commun (CN) de l'émetteur, s'il en a un.
      getter issuer_common_name : String?
      # Nom commun (CN) du sujet. Une autorité publique peut le laisser vide.
      getter subject_common_name : String?
      # Noms DNS du SAN, en minuscules.
      getter names : Array(String)

      # SubjectPublicKeyInfo, au format DER.
      @public_key : Bytes

      # Lève `Acme::Error` de code `invalidCertificate` si *der* n'est pas un
      # certificat, ou si des octets le suivent.
      def initialize(der : Bytes)
        @der = der.dup
        @not_before = @not_after = Time::UNIX_EPOCH
        @names = [] of String
        @public_key = Bytes.empty
        Crypto.with_clean_error_queue do
          cursor = @der.to_unsafe
          x509 = LibCrypto.d2i_X509(nil, pointerof(cursor), @der.size)
          raise Error.new("invalidCertificate") if x509.null?
          begin
            raise Error.new("invalidCertificate") unless cursor == @der.to_unsafe + @der.size
            @not_before = time(LibCrypto.x509_get0_not_before(x509))
            @not_after = time(LibCrypto.x509_get0_not_after(x509))
            @issuer_common_name = common_name(LibCrypto.x509_get_issuer_name(x509))
            @subject_common_name = common_name(LibCrypto.x509_get_subject_name(x509))
            @names = dns_names(x509)
            pkey = LibCrypto.x509_get_pubkey(x509)
            raise Error.new("invalidCertificate") if pkey.null?
            begin
              @public_key = Certificate.public_key(pkey)
            ensure
              LibCrypto.evp_pkey_free(pkey)
            end
          ensure
            LibCrypto.x509_free(x509)
          end
        end
      end

      # Certificat au format PEM, en lignes de 64 caractères (RFC 7468,
      # section 2).
      def to_pem : String
        String.build do |io|
          io << "-----BEGIN CERTIFICATE-----\n"
          Base64.strict_encode(@der).scan(/.{1,64}/) { |line| io << line[0] << '\n' }
          io << "-----END CERTIFICATE-----\n"
        end
      end

      # Vrai si le certificat porte la clé publique de *key*.
      def for_key?(key : Key) : Bool
        Crypto.with_clean_error_queue do
          public_key = Certificate.public_key(key.evp_pkey)
          Crypto.keep_alive(key)
          @public_key == public_key
        end
      end

      protected def self.public_key(pkey : LibCrypto::EvpPKey) : Bytes
        size = LibCrypto.i2d_pubkey(pkey, nil)
        Crypto.fail!("i2d_PUBKEY") unless size > 0
        der = Bytes.new(size)
        cursor = der.to_unsafe
        Crypto.fail!("i2d_PUBKEY") unless LibCrypto.i2d_pubkey(pkey, pointerof(cursor)) == size
        der
      end

      private def text(value : LibCrypto::ASN1_STRING) : String
        raise Error.new("invalidCertificate") if value.null?
        String.new(LibCrypto.asn1_string_get0_data(value), LibCrypto.asn1_string_length(value)).scrub
      end

      # Une date de certificat s'écrit `AAMMJJHHMMSSZ` jusqu'en 2049, puis
      # `AAAAMMJJHHMMSSZ` (RFC 5280, section 4.1.2.5).
      private def time(value : LibCrypto::ASN1_STRING) : Time
        digits = text(value)
        if digits.matches?(/\A[0-9]{12}Z\z/)
          digits = "#{digits[0, 2].to_i < 50 ? "20" : "19"}#{digits}"
        elsif !digits.matches?(/\A[0-9]{14}Z\z/)
          raise Error.new("invalidCertificate")
        end
        Time.parse_utc(digits, "%Y%m%d%H%M%SZ")
      rescue error : Time::Format::Error | ArgumentError
        raise Error.new("invalidCertificate", cause: error)
      end

      private def common_name(name : LibCrypto::X509_NAME) : String?
        return if name.null?
        index = LibCrypto.x509_name_get_index_by_nid(name, LibCrypto::NID_commonName, -1)
        return if index < 0
        text(LibCrypto.x509_name_entry_get_data(LibCrypto.x509_name_get_entry(name, index)))
      end

      private def dns_names(x509 : LibCrypto::X509) : Array(String)
        index = (0...LibCrypto.x509_get_ext_count(x509)).find do |i|
          extension = LibCrypto.x509_get_ext(x509, i)
          LibCrypto.obj_obj2nid(LibCrypto.x509_extension_get_object(extension)) == LibCrypto::NID_subject_alt_name
        end
        return [] of String unless index
        print(LibCrypto.x509_get_ext(x509, index)).split(", ").compact_map(&.lchop?("DNS:")).map(&.downcase)
      end

      # Texte d'une extension, sous la forme `DNS:a, DNS:b`. La classe équivalente
      # de la bibliothèque standard ne libère pas son BIO.
      private def print(extension : LibCrypto::X509_EXTENSION) : String
        bio = LibCrypto.BIO_new(LibCrypto.bio_s_mem)
        Crypto.fail!("BIO_new") if bio.null?
        begin
          raise Error.new("invalidCertificate") unless LibCrypto.x509v3_ext_print(bio, extension, 0, 0) == 1
          data = Pointer(UInt8).null
          size = LibCrypto.BIO_ctrl(bio, LibCrypto::BIO_CTRL_INFO, 0, pointerof(data).as(Void*))
          size > 0 ? String.new(data, size).scrub : ""
        ensure
          LibCrypto.BIO_free(bio)
        end
      end
    end

    # Chaîne de certificats : celui du serveur d'abord, puis ses intermédiaires
    # (RFC 8555, section 9.1).
    class CertificateChain
      getter certificates : Array(Certificate)

      # Lit une chaîne au format PEM.
      #
      # Lève `invalidCertificateChain` si elle est vide, ou si elle contient
      # autre chose que des certificats : une clé privée glissée dans le fichier
      # pourrait remplacer celle du serveur (RFC 8555, section 11.4).
      def self.from_pem(pem : String) : self
        certificates = [] of Certificate
        encoded = nil
        pem.each_line do |line|
          line = line.strip
          case {line, encoded}
          when {"", nil}
            # Ligne vide entre deux certificats.
          when {"-----BEGIN CERTIFICATE-----", nil}
            encoded = String::Builder.new
          when {"-----END CERTIFICATE-----", String::Builder}
            certificates << Certificate.new(Base64.decode(encoded.to_s))
            encoded = nil
          else
            raise Error.new("invalidCertificateChain") if encoded.nil? || !line.matches?(/\A[A-Za-z0-9+\/]+={0,2}\z/)
            encoded << line
          end
        end
        raise Error.new("invalidCertificateChain") if encoded || certificates.empty?
        new(certificates)
      rescue error : Base64::Error | Error
        raise Error.new("invalidCertificateChain", cause: error)
      end

      def initialize(@certificates : Array(Certificate))
      end

      # Certificat du serveur.
      def leaf : Certificate
        @certificates.first
      end

      # Chaîne complète au format PEM, réécrite à partir des certificats lus.
      def to_pem : String
        @certificates.join(&.to_pem)
      end

      # Intermédiaires seuls, au format PEM.
      def intermediates_pem : String
        @certificates[1..].join(&.to_pem)
      end

      # Vrai si le dernier certificat de la chaîne a été émis par une autorité de
      # nom commun *common_name*, par exemple `"ISRG Root X1"`.
      def issued_by?(common_name : String) : Bool
        @certificates.last.issuer_common_name == common_name
      end
    end
  end
end

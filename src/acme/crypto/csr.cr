module Acme
  module Crypto
    # CSR au format DER, signée par `key`, avec `names` en SAN.
    #
    # Le sujet reste vide : la RFC 8555, section 7.4, accepte les noms dans le
    # SAN seul, et un nom commun est limité à 64 caractères.
    #
    # Les noms sont des noms DNS en ASCII (un nom internationalisé s'écrit sous
    # sa forme `xn--`), éventuellement précédés de `*.`. Ils sont mis
    # en minuscules et les doublons sont retirés, car la casse ne compte pas
    # (RFC 4343). Lève `Acme::Error` avec le code `noName` si la liste est vide,
    # ou `invalidName` (paramètre `name`) pour un nom refusé.
    def self.csr(key : Key, names : Array(String)) : Bytes
      raise Error.new("noName") if names.empty?
      names.each do |name|
        # Échappé : un nom refusé peut contenir des caractères de contrôle.
        raise Error.new("invalidName", {"name" => name.dump_unquoted}) unless dns_name?(name)
      end
      # Sans risque d'injection : `dns_name?` exclut la virgule, le deux-points,
      # l'octet nul et le retour à la ligne, seuls caractères spéciaux ici.
      san = names.map(&.downcase).uniq!.join(',') { |name| "DNS:#{name}" }

      with_clean_error_queue do
        request = LibCrypto.x509_req_new
        fail!("X509_REQ_new") if request.null?
        begin
          # Version 1, codée 0 (RFC 2986, section 4.1).
          fail!("X509_REQ_set_version") unless LibCrypto.x509_req_set_version(request, 0) == 1
          fail!("X509_REQ_set_pubkey") unless LibCrypto.x509_req_set_pubkey(request, key.evp_pkey) == 1
          add_subject_alt_name(request, san)
          # Renvoie la taille de la signature, et non 1.
          fail!("X509_REQ_sign") unless LibCrypto.x509_req_sign(request, key.evp_pkey, LibCrypto.evp_sha256) > 0
          keep_alive(key)

          size = LibCrypto.i2d_x509_req(request, nil)
          fail!("i2d_X509_REQ") unless size > 0
          der = Bytes.new(size)
          cursor = der.to_unsafe
          fail!("i2d_X509_REQ") unless LibCrypto.i2d_x509_req(request, pointerof(cursor)) == size
          der
        ensure
          LibCrypto.x509_req_free(request)
        end
      end
    end

    private def self.add_subject_alt_name(request : LibCrypto::X509Req, san : String) : Nil
      extension = LibCrypto.x509v3_ext_nconf_nid(nil, nil, LibCrypto::NID_subject_alt_name, san)
      fail!("X509V3_EXT_nconf_nid") if extension.null?
      begin
        stack = LibCrypto.sk_new_null
        fail!("OPENSSL_sk_new_null") if stack.null?
        begin
          fail!("OPENSSL_sk_push") unless LibCrypto.sk_push(stack, extension.as(Void*)) > 0
          # La CSR reçoit une copie encodée : la pile et l'extension restent à
          # nous.
          fail!("X509_REQ_add_extensions") unless LibCrypto.x509_req_add_extensions(request, stack) == 1
        ensure
          LibCrypto.sk_free(stack)
        end
      ensure
        LibCrypto.x509_extension_free(extension)
      end
    end

    # Nom DNS au sens des certificats (RFC 5280, section 4.2.1.6) : étiquettes de
    # 1 à 63 lettres, chiffres ou tirets, sans tiret au bord, 253 caractères au
    # plus. Une dernière étiquette numérique trahit une adresse IPv4, qui n'est
    # pas un identifiant `dns`.
    #
    # L'examen se fait octet par octet : il ne dépend ni de l'UTF-8, ni des
    # règles d'ancrage des expressions régulières face à un retour à la ligne.
    private def self.dns_name?(name : String) : Bool
      return false if name.bytesize > 253
      labels = name.lchop("*.").split('.')
      return false if labels.last.each_byte.all? { |byte| 0x30 <= byte <= 0x39 }
      labels.all? do |label|
        1 <= label.bytesize <= 63 &&
          !label.starts_with?('-') && !label.ends_with?('-') &&
          label.each_byte.all? { |byte| byte == 0x2d || byte.unsafe_chr.ascii_alphanumeric? }
      end
    end
  end
end

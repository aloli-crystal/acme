require "json"
require "openssl/hmac"
require "../crypto/key"
require "../error"
require "../jose"

module Acme
  class Client
    # Liaison à un compte externe (EAB : RFC 8555, section 7.3.4).
    #
    # L'autorité fournit un identifiant de clé et une clé MAC, hors d'ACME. La
    # clé MAC est un secret : `inspect` ne la montre pas.
    struct ExternalAccount
      getter key_id : String
      @mac_key : Bytes

      # *mac_key* est en base64url, la forme que la RFC recommande ; un `=`
      # final est toléré.
      #
      # Lève `invalidMacKey` si elle est vide ou mal formée, ou
      # `invalidMacKeyId` si *key_id* est vide ou contient autre chose que de
      # l'ASCII imprimable.
      def initialize(@key_id : String, mac_key : String)
        raise Error.new("invalidMacKeyId") if @key_id.empty? || !@key_id.each_char.all? { |char| ' ' <= char <= '~' }
        @mac_key = begin
          JOSE.base64url_decode(mac_key.rstrip('='))
        rescue Error
          # Sans la cause ni la valeur : c'est un secret.
          raise Error.new("invalidMacKey")
        end
        raise Error.new("invalidMacKey") if @mac_key.empty?
      end

      # JWS de liaison, en JSON : la clé de compte, signée en HS256 par la clé
      # MAC. *url* est celle de la requête newAccount.
      protected def bind(account_key : Crypto::Key, url : String) : String
        header = JOSE.base64url({alg: "HS256", kid: @key_id, url: url}.to_json)
        payload = JOSE.base64url(JOSE.jwk(account_key))
        mac = OpenSSL::HMAC.digest(:sha256, @mac_key, "#{header}.#{payload}")
        {protected: header, payload: payload, signature: JOSE.base64url(mac)}.to_json
      end

      def to_s(io : IO) : Nil
        io << "#<" << self.class.name << ' ' << @key_id << '>'
      end

      def inspect(io : IO) : Nil
        to_s(io)
      end

      def pretty_print(pp : PrettyPrint) : Nil
        pp.text(to_s)
      end
    end
  end
end

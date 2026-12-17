require "digest/sha256"
require "./jose"

module Acme
  # Calcul des valeurs de défi (RFC 8555, section 8). Leur publication revient au
  # programme appelant.
  module Challenge
    # token + "." + empreinte de la clé de compte (RFC 8555, section 8.1).
    #
    # Le token vient du réseau et HTTP-01 en fait un nom de fichier : tout
    # caractère hors de l'alphabet base64url, et le token vide, lèvent
    # `Acme::Error` de code `invalidToken`.
    def self.key_authorization(token : String, key : Crypto::Key) : String
      raise Error.new("invalidToken") if token.empty? || !JOSE.base64url?(token)
      "#{token}.#{JOSE.thumbprint(key)}"
    end

    # Valeur de l'enregistrement TXT de DNS-01 : condensé SHA-256 de la key
    # authorization, en base64url (RFC 8555, section 8.4).
    def self.dns01_value(key_authorization : String) : String
      JOSE.base64url(Digest::SHA256.digest(key_authorization))
    end
  end
end

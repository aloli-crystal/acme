module Acme
  module Crypto
    # Clé privée, quel que soit son type.
    #
    # Un nouveau type de clé s'ajoute par une sous-classe et une ligne dans
    # `from_pem`, sans rien changer hors de `Acme::Crypto`.
    #
    # `to_s` et `inspect` ne montrent que l'algorithme : seul `to_pem` livre le
    # secret.
    abstract class Key
      # Crée une clé EC P-256.
      def self.generate : Key
        P256Key.generate
      end

      # Charge une clé privée au format PEM (PKCS#8 ou SEC 1).
      #
      # Lève `Acme::Error` avec l'un de ces codes :
      #
      # * `encryptedKey` : la clé est protégée par une phrase secrète, qui n'est
      #   jamais demandée ;
      # * `invalidKey` : pas de clé privée lisible (PEM invalide, clé publique
      #   seule), ou clé incohérente ;
      # * `unsupportedKey` : autre type, autre courbe que P-256, ou point public
      #   qui n'est pas au format non compressé de la courbe nommée.
      def self.from_pem(pem : String) : Key
        P256Key.from_pem(pem)
      end

      # Clé privée au format PEM (PKCS#8, non chiffrée). C'est un secret.
      abstract def to_pem : String

      # Valeur du champ `alg` d'un JWS, par exemple "ES256".
      abstract def jws_algorithm : String

      # Membres publics obligatoires du JWK, dans l'ordre lexicographique.
      abstract def public_jwk : Hash(String, String)

      # Signe `data` et renvoie la signature au format JWS.
      abstract def sign(data : Bytes) : Bytes

      # :nodoc:
      #
      # Clé libcrypto, pour signer une CSR. Elle reste la propriété de `self`.
      def evp_pkey : LibCrypto::EvpPKey
        raise Error.new("unsupportedKey")
      end

      def to_s(io : IO) : Nil
        io << "#<" << self.class.name << ' ' << jws_algorithm << '>'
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

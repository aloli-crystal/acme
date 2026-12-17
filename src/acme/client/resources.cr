require "json"
require "../problem"

module Acme
  class Client
    # Compte (RFC 8555, section 7.1.2).
    struct Account
      include JSON::Serializable

      # URL du compte. À conserver : elle évite une recherche à chaque usage.
      @[JSON::Field(ignore: true)]
      getter url : String = ""
      protected setter url

      # `valid`, `deactivated` ou `revoked`.
      getter status : String
      # URL de contact, par exemple `mailto:admin@example.net`.
      @[JSON::Field(key: "contact")]
      getter contacts : Array(String) = [] of String

      def valid? : Bool
        @status == "valid"
      end
    end

    # Commande de certificat (RFC 8555, section 7.1.3).
    struct Order
      include JSON::Serializable

      @[JSON::Field(ignore: true)]
      getter url : String = ""
      protected setter url

      # `pending`, `ready`, `processing`, `valid` ou `invalid`.
      getter status : String
      getter identifiers : Array(Identifier)
      # URL des autorisations, dans un ordre quelconque.
      @[JSON::Field(key: "authorizations")]
      getter authorization_urls : Array(String)
      # URL où envoyer la CSR.
      @[JSON::Field(key: "finalize")]
      getter finalize_url : String
      # URL du certificat, une fois émis.
      @[JSON::Field(key: "certificate")]
      getter certificate_url : String?
      # Erreur qui a fait échouer la commande.
      getter error : Problem?

      # Noms demandés, préfixe `*.` compris.
      def names : Array(String)
        @identifiers.map(&.value)
      end

      {% for status in %w[pending ready processing valid invalid] %}
        def {{ status.id }}? : Bool
          @status == {{ status }}
        end
      {% end %}
    end

    # Autorisation d'émettre pour un nom (RFC 8555, section 7.1.4).
    struct Authorization
      include JSON::Serializable

      @[JSON::Field(ignore: true)]
      getter url : String = ""
      protected setter url

      # `pending`, `valid`, `invalid`, `deactivated`, `expired` ou `revoked`.
      getter status : String
      getter identifier : Identifier
      getter challenges : Array(Challenge) = [] of Challenge
      # Vrai si l'autorisation vient d'un nom wildcard.
      getter? wildcard : Bool = false

      # Domaine à valider, toujours sans le préfixe `*.` (RFC 8555,
      # section 7.1.3).
      def domain : String
        @identifier.value
      end

      # Vrai si un défi reste à relever.
      def pending? : Bool
        @status == "pending"
      end

      # Vrai si le domaine est déjà validé : aucun défi n'est à relever.
      def valid? : Bool
        @status == "valid"
      end

      # Défi de type *type*, par exemple `http-01`, ou `nil` si l'autorité ne le
      # propose pas.
      def challenge?(type : String) : Challenge?
        @challenges.find { |challenge| challenge.type == type }
      end

      # Comme `challenge?`, mais lève `challengeNotOffered` (paramètres
      # `domain`, `challenge` et `offered`). Pour un wildcard, une autorité ne
      # propose en général que `dns-01`.
      def challenge(type : String) : Challenge
        challenge?(type) || raise Error.new("challengeNotOffered", {
          "domain"    => Error.printable(domain),
          "challenge" => type,
          "offered"   => Error.printable(@challenges.join(", ", &.type)),
        })
      end
    end

    # Défi proposé par l'autorité (RFC 8555, section 8).
    struct Challenge
      include JSON::Serializable

      # `http-01`, `dns-01`, `tls-alpn-01`…
      getter type : String
      getter url : String
      # `pending`, `processing`, `valid` ou `invalid`.
      getter status : String = "pending"
      # Présent pour tous les types de la RFC 8555.
      getter token : String?
      # Cause du dernier échec de validation.
      getter error : Problem?
    end
  end
end

require "json"

module Acme
  class Client
    # Répertoire de l'autorité (RFC 8555, section 7.1.1).
    struct Directory
      # Métadonnées facultatives de l'autorité.
      struct Meta
        include JSON::Serializable

        # URL des conditions d'utilisation en vigueur.
        @[JSON::Field(key: "termsOfService")]
        getter terms_of_service : String?
        getter website : String?
        # Noms à écrire dans les enregistrements CAA.
        @[JSON::Field(key: "caaIdentities")]
        getter caa_identities : Array(String) = [] of String
        # Vrai si l'autorité exige une liaison à un compte externe (EAB).
        @[JSON::Field(key: "externalAccountRequired")]
        getter? external_account_required : Bool = false

        def initialize
        end
      end

      getter meta : Meta

      @urls = {} of String => String

      # Lève `JSON::ParseException` ou `TypeCastError` si *json* n'a pas la forme
      # attendue.
      def initialize(json : String)
        fields = JSON.parse(json).as_h
        fields.each do |name, value|
          if url = value.as_s?
            @urls[name] = url
          end
        end
        meta = fields["meta"]?
        @meta = meta && meta.raw ? Meta.from_json(meta.to_json) : Meta.new
      end

      # URL de la ressource *name*, telle que le serveur l'a écrite, ou `nil` si
      # l'autorité ne la propose pas. Couvre aussi les ressources ajoutées par
      # des extensions.
      def url?(name : String) : String?
        @urls[name]?
      end
    end
  end
end

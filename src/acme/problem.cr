require "json"

module Acme
  # Identifiant ACME (RFC 8555, section 9.7.7). Le type `dns` est le seul que la
  # RFC 8555 définit.
  struct Identifier
    include JSON::Serializable

    getter type : String
    getter value : String

    def initialize(@type : String, @value : String)
    end

    # Identifiant de type `dns`.
    def self.dns(name : String) : self
      new("dns", name)
    end
  end

  # Document « problem » (RFC 7807), tel que l'autorité le renvoie dans une
  # réponse d'erreur, un défi ou une commande (RFC 8555, sections 6.7 et 8).
  #
  # Tous les champs viennent du réseau : ce sont des données non fiables.
  struct Problem
    include JSON::Serializable

    # Espace de noms des erreurs d'ACME (RFC 8555, section 6.7).
    URN_PREFIX = "urn:ietf:params:acme:error:"
    # Code d'une erreur hors de cet espace de noms.
    UNKNOWN_CODE = "unknownProblem"

    # URI du type. Absent, il vaut `about:blank` (RFC 7807, section 4.2).
    getter type : String = "about:blank"
    # Explication écrite par l'autorité.
    getter detail : String?
    # URL à visiter, pour une erreur `userActionRequired` (RFC 8555,
    # section 7.3.3).
    getter instance : String?
    # Identifiant en cause, présent seulement dans un sous-problème.
    getter identifier : Identifier?
    # Sous-problèmes (RFC 8555, section 6.7.1).
    getter subproblems : Array(Problem) = [] of Problem

    def initialize(@type : String = "about:blank", @detail : String? = nil)
    end

    # Dernier élément du type, par exemple `badNonce`, ou `unknownProblem`.
    def code : String
      name = @type.lchop?(URN_PREFIX)
      return UNKNOWN_CODE if name.nil? || name.empty? || !name.each_char.all?(&.ascii_alphanumeric?)
      name
    end

    # Paramètres d'erreur qui décrivent le problème. Les caractères de contrôle
    # y sont échappés, pour un affichage sans risque dans un terminal.
    def to_params : Hash(String, String)
      params = {"type" => Error.printable(@type)}
      if detail = @detail
        params["detail"] = Error.printable(detail)
      end
      if instance = @instance
        params["instance"] = Error.printable(instance)
      end
      params
    end
  end
end

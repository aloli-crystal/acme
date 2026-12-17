require "./problem"

module Acme
  # Base de toutes les erreurs du shard.
  #
  # Le shard ne contient aucun texte traduit : une erreur porte un code et des
  # paramètres. Le message de l'exception est le code.
  class Error < Exception
    getter code : String
    getter params : Hash(String, String)

    def initialize(@code : String, @params = {} of String => String, cause : Exception? = nil)
      super(@code, cause)
    end

    # :nodoc:
    #
    # Échappe les caractères de contrôle d'un texte reçu du réseau, sans toucher
    # aux lettres accentuées.
    def self.printable(text : String) : String
      text.inspect_unquoted
    end
  end

  # Erreur renvoyée par l'autorité (document « problem », RFC 8555,
  # section 6.7).
  #
  # `code` est le dernier élément du type (`badCSR`, `rateLimited`…), ou
  # `unknownProblem`. `params` contient `status` et `type`, et selon le cas
  # `url`, `detail`, `instance` et `retryAfter` (en secondes).
  class ProblemError < Error
    # Statut HTTP de la réponse.
    getter status : Int32
    # Champ `type` complet, par exemple "urn:ietf:params:acme:error:badNonce".
    getter type : String
    # Champ `detail`, texte écrit par l'autorité.
    getter detail : String?
    # Document complet, avec ses sous-problèmes.
    getter problem : Problem
    # Délai demandé par l'en-tête Retry-After, s'il est présent.
    property retry_after : Time::Span?

    def initialize(code : String, @status : Int32, @type : String, @detail : String? = nil,
                   params = {} of String => String, problem : Problem? = nil,
                   @retry_after : Time::Span? = nil)
      @problem = problem || Problem.new(@type, @detail)
      super(code, params)
    end

    # Sous-problèmes, chacun avec l'identifiant en cause s'il est connu
    # (RFC 8555, section 6.7.1).
    def subproblems : Array(Problem)
      @problem.subproblems
    end

    # :nodoc:
    #
    # Erreur de la classe qui convient à *problem*.
    def self.build(status : Int32, problem : Problem, url : String, retry_after : Time::Span? = nil) : ProblemError
      params = problem.to_params
      params["status"] = status.to_s
      params["url"] = printable(url)
      params["retryAfter"] = retry_after.total_seconds.ceil.to_i64.to_s if retry_after
      error_class = case problem.code
                    when "badNonce"    then BadNonce
                    when "rateLimited" then RateLimited
                    else                    ProblemError
                    end
      error_class.new(problem.code, status, problem.type, problem.detail, params, problem, retry_after)
    end
  end

  # Nonce refusé (RFC 8555, section 6.5), alors que le client a épuisé ses
  # nouvelles tentatives.
  class BadNonce < ProblemError
  end

  # Limite de débit atteinte (RFC 8555, section 6.6). `retry_after` donne le
  # délai à respecter, si l'autorité l'indique.
  class RateLimited < ProblemError
  end
end

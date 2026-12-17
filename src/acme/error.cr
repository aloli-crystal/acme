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
  end
end

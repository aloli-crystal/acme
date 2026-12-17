# Vérifications indépendantes de la bibliothèque, par la commande `openssl`.
# Elle accepte OpenSSL et LibreSSL : le `/usr/bin/openssl` de macOS convient.
module OpenSSLCli
  record Result, success : Bool, output : String, error : String

  def self.run(args : Array(String), input : String | Bytes = "") : Result
    output = IO::Memory.new
    error = IO::Memory.new
    stdin = IO::Memory.new(input.to_slice)
    status = Process.run("openssl", args, input: stdin, output: output, error: error)
    Result.new(status.success?, output.to_s, error.to_s)
  end

  # Lève si la commande échoue : sert à fabriquer des données de test.
  def self.run!(args : Array(String), input : String | Bytes = "") : String
    result = run(args, input)
    raise "openssl #{args.first} a échoué : #{result.error}" unless result.success
    result.output
  end

  # Vérifie une signature `r || s` avec la clé publique, en SHA-256.
  def self.verify?(public_pem : String, raw_signature : Bytes, data : Bytes) : Bool
    key_file = File.tempfile("acme-pub", ".pem", &.print(public_pem))
    signature_file = File.tempfile("acme-sig", ".der", &.write(EcDer.signature(raw_signature)))
    run(["dgst", "-sha256", "-verify", key_file.path, "-signature", signature_file.path], data)
      .output.includes?("Verified OK")
  ensure
    key_file.try &.delete
    signature_file.try &.delete
  end
end

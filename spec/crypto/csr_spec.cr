require "../spec_helper"

private def read_csr(der : Bytes) : OpenSSLCli::Result
  pem = EcDer.pem("CERTIFICATE REQUEST", der)
  OpenSSLCli.run(["req", "-verify", "-noout", "-text"], pem)
end

private def csr_pem(der : Bytes) : String
  EcDer.pem("CERTIFICATE REQUEST", der)
end

describe "Acme::Crypto.csr" do
  it "produit une CSR qu'openssl vérifie, avec les noms demandés" do
    key = Acme::Crypto::Key.generate
    names = ["example.net", "*.example.net", "xn--caf-dma.example", "localhost"]
    result = read_csr(Acme::Crypto.csr(key, names))
    (result.output + result.error).should match(/verify OK/)
    result.output.scan(/DNS:([^\s,]+)/).map(&.[1]).should eq(names)
    result.output.should contain("ecdsa-with-SHA256")
    # Version 1, codée 0 : LibreSSL affiche « 0 (0x0) ».
    result.output.should match(/Version: [01] \(0x0\)/)
  end

  it "porte la clé publique de la clé donnée, et un sujet vide" do
    key = Acme::Crypto::Key.generate
    pem = csr_pem(Acme::Crypto.csr(key, ["example.net"]))
    OpenSSLCli.run!(["req", "-noout", "-pubkey"], pem).gsub(/\s/, "")
      .should eq(EcDer.public_pem(key.public_jwk).gsub(/\s/, ""))
    OpenSSLCli.run!(["req", "-noout", "-subject"], pem).strip.should match(/\Asubject=\s*\/?\z/)
  end

  it "met les noms en minuscules et retire les doublons, quelle que soit la casse" do
    names = ["Example.NET", "*.example.net", "example.net", "*.EXAMPLE.net"]
    result = read_csr(Acme::Crypto.csr(Acme::Crypto::Key.generate, names))
    result.output.scan(/DNS:([^\s,]+)/).map(&.[1]).should eq(["example.net", "*.example.net"])
  end

  it "accepte cent noms et retire les doublons" do
    names = Array.new(100) { |i| "hote-#{i}.example.net" }
    result = read_csr(Acme::Crypto.csr(Acme::Crypto::Key.generate, names + names))
    result.output.scan(/DNS:([^\s,]+)/).map(&.[1]).should eq(names)
  end

  it "accepte les longueurs limites" do
    label = "a" * 63
    name = "#{label}.#{label}.#{label}.#{"b" * 61}"
    name.bytesize.should eq(253)
    read_csr(Acme::Crypto.csr(Acme::Crypto::Key.generate, [name])).output.should contain("DNS:#{name}")

    too_long = "#{label}.#{label}.#{label}.#{"b" * 62}"
    too_long.bytesize.should eq(254)
    expect_acme_error("invalidName") { Acme::Crypto.csr(Acme::Crypto::Key.generate, [too_long]) }
  end

  it "refuse une liste vide" do
    expect_acme_error("noName") { Acme::Crypto.csr(Acme::Crypto::Key.generate, [] of String) }
  end

  it "refuse tout nom qui n'est pas un nom DNS" do
    key = Acme::Crypto::Key.generate
    [
      "", ".", "example.net.", ".example.net", "a..b",
      "example.net,DNS:evil.example", "example.net\0.evil.example",
      "example.net\n", "\nexample.net", "example.net\r\n[x]", "example.net\\0",
      "email:a", "IP:127.0.0.1", "@section", "a b", " a", "é.example", "\xff.example",
      "*", "*.", "**.example.net", "a.*.example.net", "*a.example.net", "*.*.example.net",
      "-a.example", "a-.example", "a_b.example", "192.0.2.1", "2001:db8::1",
      "#{"a" * 64}.example", (["a" * 49] * 6).join('.'),
    ].each do |name|
      expect_acme_error("invalidName") { Acme::Crypto.csr(key, ["example.net", name]) }
    end
  end

  it "donne le nom refusé sous une forme échappée" do
    error = expect_acme_error("invalidName") do
      Acme::Crypto.csr(Acme::Crypto::Key.generate, ["a\nb"])
    end
    error.params.should eq({"name" => "a\\nb"})
  end

  it "laisse la file d'erreurs d'OpenSSL vide" do
    Acme::Crypto.csr(Acme::Crypto::Key.generate, ["example.net"])
    LibCrypto.err_get_error.should eq(0)
  end
end

require "../spec_helper"

describe Acme::Crypto::CertificateChain do
  ca = TestCA.new("Racine de test")
  key = Acme::Crypto::Key.generate
  names = ["example.net", "*.example.net"]
  leaf = ca.issue(key, names)

  it "lit les champs du certificat" do
    chain = Acme::Crypto::CertificateChain.from_pem(leaf + "\n" + ca.certificate)
    chain.certificates.size.should eq(2)
    certificate = chain.leaf
    certificate.names.should eq(names)
    certificate.issuer_common_name.should eq("Racine de test")
    certificate.subject_common_name.should be_nil
    certificate.not_before.should be_close(Time.utc, 5.minutes)
    certificate.not_after.should be_close(Time.utc + 90.days, 5.minutes)
    certificate.for_key?(key).should be_true
    certificate.for_key?(Acme::Crypto::Key.generate).should be_false
    chain.certificates.last.subject_common_name.should eq("Racine de test")
    chain.issued_by?("Racine de test").should be_true
    chain.issued_by?("Racine").should be_false
  end

  it "lit une date au-delà de 2049" do
    far = Acme::Crypto::CertificateChain.from_pem(ca.issue(key, names, days: 20_000)).leaf
    far.not_after.should be_close(Time.utc + 20_000.days, 5.minutes)
  end

  it "réécrit le PEM à l'identique, fins de ligne normalisées" do
    chain = Acme::Crypto::CertificateChain.from_pem((leaf + ca.certificate).gsub("\n", "\r\n"))
    chain.to_pem.should eq(leaf + ca.certificate)
    chain.intermediates_pem.should eq(ca.certificate)
    chain.leaf.to_pem.should eq(leaf)
  end

  it "refuse tout ce qui n'est pas une suite de certificats" do
    body = leaf.lines[1..-2].join('\n')
    [
      "", "\n", "texte", leaf + key.to_pem, key.to_pem + leaf, "texte\n" + leaf, leaf + "texte",
      leaf.rchop("-----END CERTIFICATE-----\n"), leaf + "-----BEGIN CERTIFICATE-----\n",
      "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
      "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
      "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n",
      "-----BEGIN TRUSTED CERTIFICATE-----\n#{body}\n-----END TRUSTED CERTIFICATE-----\n",
      "-----BEGIN CERTIFICATE-----\n#{Base64.encode(Base64.decode(body) + Bytes[0])}-----END CERTIFICATE-----\n",
      leaf.sub("\n", "\n-----BEGIN CERTIFICATE-----\n"),
      "\u0000", "\xff\xfe",
    ].each do |pem|
      expect_acme_error("invalidCertificateChain") { Acme::Crypto::CertificateChain.from_pem(pem) }
    end
  end
end

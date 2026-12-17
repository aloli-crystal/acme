require "spec"
require "../src/acme"
require "./support/*"

# Vérifie que le bloc lève une `Acme::Error` de code *code*, et la renvoie.
def expect_acme_error(code : String, file = __FILE__, line = __LINE__, &) : Acme::Error
  error = expect_raises(Acme::Error, file: file, line: line) { yield }
  error.code.should eq(code), file: file, line: line
  error
end

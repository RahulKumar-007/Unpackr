class Unpackr < Formula
  desc "Low-disk-space archive extraction engine and native GUI"
  homepage "https://github.com/RahulKumar-007/Unpackr"
  url "https://github.com/RahulKumar-007/Unpackr/archive/refs/tags/v0.2.1.tar.gz"
  sha256 "6ca123e5c951401151bf896a51a452c58529bfe5c66f2707ac20ec025592dc80"
  license any_of: ["MIT", "Apache-2.0"]
  head "https://github.com/RahulKumar-007/Unpackr.git", branch: "main"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: ".")
    generate_completions_from_executable(bin/"unpackr", "completions")
  end

  test do
    assert_match "unpackr #{version}", shell_output("#{bin}/unpackr --version")
  end
end

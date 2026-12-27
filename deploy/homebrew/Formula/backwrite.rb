# SPDX-License-Identifier: Apache-2.0
class Backwrite < Formula
  desc "Zero-Docker database security gateway, PII masking proxy, and CoW branching CLI"
  homepage "https://backwrite.dev"
  url "https://github.com/BackWrite/BackWriteOSS/archive/refs/tags/v0.1.0.tar.gz"
  license "Apache-2.0"
  head "https://github.com/BackWrite/BackWriteOSS.git", branch: "main"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: "crates/bw-cli")
  end

  test do
    assert_match "Backwrite", shell_output("#{bin}/bw --help")
  end
end

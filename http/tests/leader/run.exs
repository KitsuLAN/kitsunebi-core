# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test, do: raise("Run with MIX_ENV=test")
alias Kitsunebi.{Native, Passport}
{pub, key} = :crypto.generate_key(:eddsa, :ed25519)
issuer = Passport.issuer(pub)
Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
{:ok, pid} = Bandit.start_link(plug: Kitsunebi.HTTP.Router, ip: {127, 0, 0, 1}, port: 0)
{:ok, {_, port}} = ThousandIsland.listener_info(pid)
ns = "sdk:demo"
now = System.system_time(:second)

sign = fn action, fields ->
  Passport.sign(
    Map.merge(
      %{"iss" => issuer, "namespace" => ns, "action" => action, "iat" => now, "exp" => now + 300},
      fields
    ),
    key
  )
end

hash = fn data -> Base.encode16(Native.blake3_hash(data), case: :lower) end

manifest = fn v ->
  Jason.encode!(%{
    format: "kitsunebi-release/1",
    name: "demo",
    version: v,
    files: [%{path: "a.bin", blake3: hash.("a\0b"), size: 3}],
    includes: []
  })
end

first = manifest.("1")
second = manifest.("2")

write = fn branch, author, resource ->
  sign.("snapshot:write", %{"sub" => author, "branch" => branch, "resource" => resource})
end

env = [
  {"KN_URL", "http://127.0.0.1:#{port}"},
  {"KN_NS", ns},
  {"KN_ISSUER", issuer},
  {"KN_UPLOAD", sign.("cas:upload", %{"max_bytes" => 1_000_000})},
  {"KN_DOWNLOAD", sign.("cas:download", %{"resource" => "*"})},
  {"KN_TINY", sign.("cas:upload", %{"max_bytes" => 3})},
  {"KN_READ", sign.("snapshot:read", %{"branch" => "main"})},
  {"KN_ALL", sign.("snapshot:read", %{"branch" => "*"})},
  {"KN_FIRST", first},
  {"KN_SECOND", second},
  {"KN_A", write.("main", "автор", "blake3:" <> hash.(first))},
  {"KN_B", write.("main", "b", "blake3:" <> hash.(second))},
  {"KN_FORK", write.("draft", "b", "blake3:" <> hash.(second))},
  {"KN_RESTORE", write.("main", "b", "revision:1")}
]

{_, 0} =
  System.cmd("sh", ["tests/leader/run.sh"],
    cd: Path.expand("../..", __DIR__),
    env: env,
    into: IO.stream()
  )

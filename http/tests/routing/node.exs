# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test && is_nil(Process.whereis(Kitsunebi.Supervisor)),
  do: raise("use MIX_ENV=test mix run --no-start")

[exe] = System.argv()
dir = Path.join(System.tmp_dir!(), "kn-routing-" <> Base.encode16(:crypto.strong_rand_bytes(12)))
File.mkdir!(dir)

for key <- [:s3, :peer_url, :peer_token, :peer_token_file, :peer_address] do
  Application.delete_env(:kitsunebi, key)
end

for {key, value} <- [
      data_dir: dir,
      traffic_dir: dir,
      port: nil,
      snapshot_scheduler: false,
      mirror_interval_ms: :infinity
    ] do
  Application.put_env(:kitsunebi, key, value)
end

{:ok, _} = Application.ensure_all_started(:kitsunebi)
alias Kitsunebi.{Store, Passport, Quota}

defmodule InstallProxy do
  def init(opts), do: opts

  def call(conn, delay) do
    Process.put(:install_bench, true)
    :ets.update_counter(:install_bench, :requests, 1)
    if delay > 0, do: Process.sleep(delay)

    try do
      case {:ets.lookup_element(:install_bench, :mode, 2), conn.method} do
        {"gone", "POST"} -> Plug.Conn.send_resp(conn, 404, "")
        {"deny", "POST"} -> Plug.Conn.send_resp(conn, 403, "")
        _ -> Kitsunebi.HTTP.Router.call(conn, [])
      end
    after
      Process.delete(:install_bench)
    end
  end
end

:ets.new(:install_bench, [:named_table, :public])
{pub, _key} = :crypto.generate_key(:eddsa, :ed25519)
issuer = Passport.issuer(pub)
Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
name = "bench:install"
ns = Quota.bind(issuer, name)
:ok = Store.set_public(ns, issuer, name, true)
hex = fn hash -> Base.encode16(hash, case: :lower) end

put = fn data ->
  {:ok, u} = Store.feed(Store.upload(ns, byte_size(data)), data)
  {:ok, %{hash: hash}} = Store.finish(u)
  {:ok, _} = Store.ref(ns, hash)
  hex.(hash)
end

try do
  root = put.(for i <- 0..63, into: <<>>, do: :binary.copy(<<i>>, 16384))
  IO.puts("delay_ms,round,mode,elapsed_us,charged,payload,replans,requests,reads,storage")

  for delay <- [0, 20] do
    {:ok, pid} = Bandit.start_link(plug: {InstallProxy, delay}, ip: {127, 0, 0, 1}, port: 0)
    {:ok, {_, port}} = ThousandIsland.listener_info(pid)

    for round <- 0..9 do
      modes = ~w(verified knr1 bridge gone deny)

      for mode <- if(rem(round, 2) == 0, do: modes, else: Enum.reverse(modes)) do
        :ets.insert(:install_bench, [{:reads, 0, 0}, {:requests, 0}, {:mode, mode}])

        {out, status} =
          System.cmd(exe, ["http://127.0.0.1:#{port}", root, mode], stderr_to_stdout: true)

        if status != 0, do: raise("client failed: " <> out)
        [{:reads, reads, bytes}] = :ets.lookup(:install_bench, :reads)
        count = :ets.lookup_element(:install_bench, :requests, 2)
        expected = Map.get(%{"verified" => 2, "gone" => 3}, mode, 1)
        ^expected = count
        IO.puts("#{delay},#{round},#{mode},#{String.trim(out)},#{count},#{reads},#{bytes}")
      end
    end

    Supervisor.stop(pid)
  end
after
  Application.stop(:kitsunebi)
  File.rm_rf!(dir)
end

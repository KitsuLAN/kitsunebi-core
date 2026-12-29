# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test && is_nil(Process.whereis(Kitsunebi.Supervisor)),
  do: raise("use MIX_ENV=test mix run --no-start")

[dir] = System.argv()

for key <- [:s3, :peer_url, :peer_token, :peer_token_file, :peer_address],
    do: Application.delete_env(:kitsunebi, key)

for {key, value} <- [
      data_dir: dir,
      traffic_dir: dir,
      port: nil,
      snapshot_scheduler: false,
      mirror_interval_ms: :infinity
    ],
    do: Application.put_env(:kitsunebi, key, value)

{:ok, _} = Application.ensure_all_started(:kitsunebi)
alias Kitsunebi.{Store, Passport, Quota}

defmodule NegotiationBench do
  def init(opts), do: opts

  def call(%{path_info: ["v1", "public", "ws"]} = conn, delay) do
    :ets.update_counter(:alpn_test, :upgrades, 1, {:upgrades, 0})

    if delay == 0 do
      Kitsunebi.HTTP.Router.call(conn, [])
    else
      Kitsunebi.HTTP.WSS.upgrade(conn, fn ->
        :ets.update_counter(:alpn_test, :reads, 1, {:reads, 0})
        Process.sleep(delay)
      end)
    end
  end

  def call(conn, delay) do
    key =
      {Plug.Conn.get_http_protocol(conn), Plug.Conn.get_peer_data(conn).port,
       case conn.path_info do
         ["v1", "features", _] -> "features"
         rest -> List.last(rest)
       end}

    :ets.update_counter(:alpn_test, key, 1, {key, 0})
    Process.sleep(delay)
    Kitsunebi.HTTP.Router.call(conn, [])
  end
end

:ets.new(:alpn_test, [:named_table, :public])
{pub, _} = :crypto.generate_key(:eddsa, :ed25519)
issuer = Passport.issuer(pub)
Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
name = "bench:alpn"
ns = Quota.bind(issuer, name)
:ok = Store.set_public(ns, issuer, name, true)
data = :binary.copy(<<47>>, 2_097_883)
{:ok, u} = Store.feed(Store.upload(ns, byte_size(data)), data)
{:ok, %{hash: hash}} = Store.finish(u)
{:ok, _} = Store.ref(ns, hash)

modes = if System.get_env("KN_WSS") == "1", do: [false, true, :ws], else: [false, true]
Application.put_env(:kitsunebi, :wss, true)

for delay <- [0, 20], h2 <- modes do
  :ets.delete_all_objects(:alpn_test)

  {:ok, pid} =
    Bandit.start_link(
      plug: {NegotiationBench, delay},
      scheme: :https,
      ip: {127, 0, 0, 1},
      port: 0,
      certfile: Path.join(dir, "cert.pem"),
      keyfile: Path.join(dir, "key.pem"),
      http_2_options: [enabled: h2 != false]
    )

  {:ok, {_, port}} = ThousandIsland.listener_info(pid)
  IO.puts("delay=#{delay} h2=#{h2}")

  {_, 0} =
    System.cmd(
      Path.join(dir, "client"),
      [
        "https://127.0.0.1:#{port}",
        Path.join(dir, "ca.pem"),
        Base.encode16(hash, case: :lower),
        to_string(h2)
      ],
      into: IO.stream()
    )

  if h2 == :ws do
    2 = :ets.lookup_element(:alpn_test, :upgrades, 2)
    if delay > 0, do: 302 = :ets.lookup_element(:alpn_test, :reads, 2)
  else
    rows = :ets.tab2list(:alpn_test)
    [protocol] = Enum.uniq(for {{p, _, _}, _} <- rows, do: p)
    true = protocol == if(h2, do: :"HTTP/2", else: :"HTTP/1.1")

    totals =
      Enum.reduce(rows, %{}, fn {{_, _, route}, n}, acc ->
        Map.update(acc, route, n, &(&1 + n))
      end)

    %{"verified" => 225, "pairs" => 25, "ranges" => 25, "features" => 2} = totals
    277 = Enum.sum(Map.values(totals))
    ports = Enum.uniq(for {{_, port, _}, _} <- rows, do: port)
    IO.inspect({protocol, length(ports), Enum.sum(for {_, n} <- rows, do: n)})
  end

  Supervisor.stop(pid)
end

# Faults only on the isolated listener. A delayed request never blocks the next ID.
if System.get_env("KN_WSS") == "1" do
  defmodule FaultSocket do
    alias Kitsunebi.HTTP.WSS
    def init([]), do: []

    def init(n) when is_integer(n) do
      {:ok, state} = WSS.init(fn -> :ok end)
      {:ok, {n, state}}
    end

    def call(conn, _) do
      n = :ets.update_counter(:alpn_test, :attempts, 1, {:attempts, 0})

      if n == 1,
        do: Plug.Conn.send_resp(conn, 403, ""),
        else: Plug.Conn.upgrade_adapter(conn, :websocket, {__MODULE__, n, []})
    end

    def handle_in(_, {2, _} = s), do: {:stop, :normal, s}

    def handle_in({<<"KNW1", 1, id::64, _::binary>>, _}, {3, state}) do
      {:push, {:binary, <<"KNW1", 3, id::64, 200::16, 0::64>>}, {4, state}}
    end

    def handle_in({<<"KNW1", 1, id::64, _::256, 16384::64, _::32>>, _}, {4, state}) do
      :ets.insert(:alpn_test, {{:delayed, id}, true})
      {:ok, {4, state}}
    end

    def handle_in({<<"KNW1", 2, id::64>>, _}, {4, state}) do
      [{{:delayed, ^id}, true}] = :ets.take(:alpn_test, {:delayed, id})
      :ets.update_counter(:alpn_test, :cancelled, 1, {:cancelled, 0})
      {:ok, {4, state}}
    end

    def handle_in({<<"KNW1", 1, _::64, _::256, 32768::64, _::32>>, _} = msg, {4, state}) do
      2 = :ets.lookup_element(:alpn_test, :cancelled, 2)
      wrap(WSS.handle_in(msg, state))
    end

    def handle_in(msg, {4, state}), do: wrap(WSS.handle_in(msg, state))
    def handle_info(msg, {4, state}), do: wrap(WSS.handle_info(msg, state))
    defp wrap({:ok, state}), do: {:ok, {4, state}}
    defp wrap({:push, msg, state}), do: {:push, msg, {4, state}}
  end

  {:ok, pid} =
    Bandit.start_link(
      plug: {FaultSocket, []},
      scheme: :https,
      ip: {127, 0, 0, 1},
      port: 0,
      certfile: Path.join(dir, "cert.pem"),
      keyfile: Path.join(dir, "key.pem")
    )

  {:ok, {_, port}} = ThousandIsland.listener_info(pid)

  {_, 0} =
    System.cmd(
      Path.join(dir, "client"),
      [
        "https://127.0.0.1:#{port}",
        Path.join(dir, "ca.pem"),
        Base.encode16(hash, case: :lower),
        "faults"
      ],
      into: IO.stream()
    )

  3 = :ets.lookup_element(:alpn_test, :attempts, 2)
  2 = :ets.lookup_element(:alpn_test, :cancelled, 2)
  Supervisor.stop(pid)
  IO.puts("Upgrade refusal, reconnect, corruption, deadline and cancellation OK")
end

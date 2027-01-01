# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test and
         not Enum.any?(System.get_env(), fn {k, _} -> String.starts_with?(k, "KITSUNEBI_") end),
       do: raise("use MIX_ENV=test without KITSUNEBI_* overrides")

defmodule CollectionTest do
  alias Kitsunebi.Passport

  def init(opts), do: opts

  def call(conn, counts) do
    if conn.method in ["PUT", "POST"] do
      [len] = Plug.Conn.get_req_header(conn, "content-length")
      :atomics.add(counts, 1, 1)
      :atomics.add(counts, 2, String.to_integer(len))

      if String.ends_with?(conn.request_path, "/batch/upload") do
        :atomics.add(counts, 3, String.to_integer(len))
      end
    end

    Kitsunebi.HTTP.Router.call(conn, Kitsunebi.HTTP.Router.init([]))
  end

  def run do
    bin = Path.expand("../target/debug/kn-archive", __DIR__)
    root = Path.join(System.tmp_dir!(), "kac-" <> Base.encode16(:crypto.strong_rand_bytes(16)))
    File.mkdir!(root)

    try do
      Application.put_env(:kitsunebi, :data_dir, Path.join(root, "node"))
      Application.put_env(:kitsunebi, :disk_reserve_bytes, 8 * 1024 * 1024 * 1024)
      Mix.Task.run("app.start")
      {pk, key} = :crypto.generate_key(:eddsa, :ed25519)
      issuer = Passport.issuer(pk)
      Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
      ns = "test:archive"
      now = System.system_time(:second)

      sign = fn fields ->
        Passport.sign(
          Map.merge(
            %{"iss" => issuer, "namespace" => ns, "iat" => now, "exp" => now + 600},
            fields
          ),
          key
        )
      end

      counts = :atomics.new(3, [])
      {:ok, pid} = Bandit.start_link(plug: {__MODULE__, counts}, ip: {127, 0, 0, 1}, port: 0)
      {:ok, {_, port}} = ThousandIsland.listener_info(pid)
      base = "http://127.0.0.1:#{port}"

      cmd = fn args, passes ->
        child = Port.open({:spawn_executable, bin}, [:binary, :exit_status, args: args, cd: root])
        if passes != [], do: Port.command(child, Enum.map(passes, &[&1, "\n"]))
        collect(child, "")
      end

      File.mkdir!(Path.join(root, "src"))
      for i <- 1..1024, do: File.write!(Path.join(root, "src/#{i}"), <<i::64, 0::16320>>)
      File.write!(Path.join(root, "meta.json"), Jason.encode!(%{title: "Тест"}))
      pub = cmd.(["keygen", "key"], [])

      %{"manifest" => hash} =
        cmd.(["create", "src", "original", "meta.json", "key"], []) |> Jason.decode!()

      upload = sign.(%{"action" => "cas:upload", "max_bytes" => 16 * 1024 * 1024})

      write =
        sign.(%{
          "action" => "snapshot:write",
          "branch" => "main",
          "sub" => "test",
          "resource" => "blake3:" <> hash
        })

      read = sign.(%{"action" => "snapshot:read", "branch" => "main"})

      publish = fn ->
        cmd.(["publish", "original", pub, base, ns, "main", "0", "test-create"], [upload, write])
        |> Jason.decode!()
      end

      %{"manifest" => ^hash, "revision" => 1, "replayed" => false} = publish.()
      %{"manifest" => ^hash, "revision" => 1, "replayed" => true} = publish.()
      cmd.(["fetch", "copy", pub, base, ns, "main", "1", hash], [read])

      # Two full blocks, a short tail, and a renamed small object.
      File.mkdir!(Path.join(root, "blocks"))
      large = Path.join(root, "blocks/large")
      File.write!(large, [:binary.copy("a", 4_194_304), :binary.copy("b", 4_194_304), "old"])
      File.write!(Path.join(root, "blocks/x"), "small")
      scan = sign.(%{"action" => "cas:download", "resource" => "*"})

      publish_blocks = fn dir, prev, expected ->
        %{"manifest" => m, "linked_bytes" => linked} =
          cmd.(["create", "--incremental", "blocks", dir, "meta.json", "key", prev], [])
          |> Jason.decode!()

        grant =
          sign.(%{
            "action" => "snapshot:write",
            "branch" => "main",
            "sub" => "test",
            "resource" => "blake3:" <> m
          })

        r =
          cmd.(["publish", dir, pub, base, ns, "main", expected, dir, "--check"], [
            upload,
            grant,
            scan
          ])
          |> Jason.decode!()

        {m, linked, r}
      end

      {m1, 0, %{"uploaded_bytes" => 8_388_616, "revision" => 2}} =
        publish_blocks.("first", "original", "1")

      cmd.(["fetch", "local", pub, base, ns, "main", "2", m1], [read])
      File.rename!(Path.join(root, "blocks/x"), Path.join(root, "blocks/y"))
      File.write!(large, [:binary.copy("a", 4_194_304), :binary.copy("b", 4_194_304), "new"])

      for idx <- 1..3, do: :atomics.put(counts, idx, 0)

      {m2, 8_388_613, %{"uploaded_bytes" => 3, "present_bytes" => 8_388_613, "revision" => 3}} =
        publish_blocks.("second", "first", "2")

      45 = :atomics.get(counts, 3)
      5 = :atomics.get(counts, 1)

      IO.puts(
        "KAC2 second publish incl. metadata: 5 requests, #{:atomics.get(counts, 2)} request body bytes"
      )

      cmd.(["fetch", "local2", pub, base, ns, "main", "3", m2, "local"], [read])
      cmd.(["verify", "local2", pub, "local"], [])
      Application.stop(:kitsunebi)

      cmd.(["restore", "local2", pub, "out2"], [])
      true = File.read!(large) == File.read!(Path.join(root, "out2/large"))
      "small" = File.read!(Path.join(root, "out2/y"))
      IO.puts("KAC2: 8388613 bytes present, 3 uploaded, offline restore OK")

      for f <- ["originals.knf", "catalog.kac"] do
        true =
          File.read!(Path.join(root, "original/" <> f)) ==
            File.read!(Path.join(root, "copy/" <> f))
      end

      cmd.(["restore", "copy", pub, "out"], [])

      for i <- 1..1024 do
        <<^i::64, 0::16320>> = File.read!(Path.join(root, "out/#{i}"))
      end

      IO.puts("KAC1 publish + replay + fetch + offline restore: 1024 files OK")
    after
      Application.stop(:kitsunebi)
      File.rm_rf!(root)
    end
  end

  defp collect(child, acc) do
    receive do
      {^child, {:data, bytes}} -> collect(child, acc <> bytes)
      {^child, {:exit_status, 0}} -> String.trim(acc)
      {^child, {:exit_status, status}} -> raise "kn-archive exited #{status}"
    after
      120_000 -> raise "timeout"
    end
  end
end

CollectionTest.run()

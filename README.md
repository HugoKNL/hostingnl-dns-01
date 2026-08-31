# hostingnl-dns-01

A [Caddy](https://caddyserver.com) DNS provider module for solving ACME
`DNS-01` challenges via the [Hosting.nl](https://www.hosting.nl) DNS API.

Implements `libdns.Provider` (`AppendRecords` / `DeleteRecords`) and registers
as Caddy module `dns.providers.hostingnl`.

## Build

```
xcaddy build --with github.com/HugoKNL/hostingnl-dns-01
```

or with Nix:

```nix
pkgs.caddy.withPlugins {
  plugins = [ "github.com/HugoKNL/hostingnl-dns-01@v0.1.0" ];
}
```

## Configuration

```
tls {
    dns hostingnl {
        api_token {env.HOSTINGNL_API_TOKEN}
    }
}
```

The token may also be supplied via a file by setting the
`HOSTINGNL_API_TOKEN_FILE` environment variable.

## License

MIT

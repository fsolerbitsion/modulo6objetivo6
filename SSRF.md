# SSRF en `ImportController`: análisis y corrección

> Módulo 6 · Objetivo 6. Se supone ASP.NET Core 8 (`SocketsHttpHandler`, `IHttpClientFactory`).
> El atacante es un **usuario autenticado legítimo** que controla la URL que el servidor va a pedir.

---

## Índice

1. [Vulnerabilidades y peticiones de ataque](#1-vulnerabilidades-ssrf-y-peticiones-de-ataque)
2. [Qué tiene de peligroso `HttpClient` por defecto](#2-qué-tiene-de-peligroso-httpclient-por-defecto)
3. [`UrlGuard`](#3-urlguard)
4. [`HttpClient` seguro en `Program.cs`](#4-httpclient-seguro-en-programcs)
5. [La ventana TOCTOU y cómo la cierra `ConnectCallback`](#5-la-ventana-toctou-y-cómo-la-cierra-connectcallback)
6. [Endpoint corregido, validación de imagen y errores genéricos](#6-endpoint-corregido-validación-de-imagen-y-errores-genéricos)
7. [Por qué siguen haciendo falta las defensas de red](#7-por-qué-siguen-haciendo-falta-las-defensas-de-red)
8. [Checklist final y casos de prueba](#8-checklist-final-y-casos-de-prueba)

---

## 1. Vulnerabilidades SSRF y peticiones de ataque

### Hallazgos

| # | Ubicación | Vulnerabilidad | Impacto |
|---|-----------|----------------|---------|
| V1 | `ImportAvatar` (A) | **SSRF de respuesta completa (full-read).** `GetAsync(dto.Url)` sin ninguna validación, y el cuerpo crudo vuelve al atacante con el `Content-Type` que puso el destino. | Lectura de metadatos de la nube (credenciales IAM), paneles internos, APIs sin autenticación de la red interna. Además, la API sirve HTML/JS arbitrario desde su propio origen. |
| V2 | `RegisterWebhook` (B) | **SSRF con POST y respuesta completa.** Devuelve `StatusCode` y `body` del destino. | Igual que V1, y además permite **acciones que cambian estado** (POST) contra servicios internos. El código de estado sirve como oráculo para escanear puertos y hosts. |
| V3 | Ambos | **Se siguen las redirecciones automáticamente** (`AllowAutoRedirect = true` por defecto, hasta 50 saltos). | Cualquier validación hecha sobre la URL inicial se puede saltear con un 30x. |
| V4 | Ambos | **No hay límite de tiempo ni de tamaño** (`Timeout` = 100 s, `MaxResponseContentBufferSize` ≈ 2 GB). | DoS: respuestas gigantes o lentas (*slowloris*) agotan memoria, hilos y sockets. |
| V5 | Ambos | **Los errores filtran información.** Las excepciones (`HttpRequestException: Connection refused (10.0.0.5:8080)`) y la diferencia entre "rechazado", "timeout" y "200" sirven de oráculo. | Mapeo de la red interna aunque no se lea el cuerpo (SSRF ciego). |
| V6 | Ambos | **No se valida el DNS** (sin resolución ni comprobación de IP) y **no hay protección contra DNS rebinding**. | Un dominio del atacante puede apuntar a `127.0.0.1`, `10.x` o `169.254.169.254`. |

### Peticiones de ejemplo (contra el código vulnerable)

Como el código original no valida nada, alcanza con pasar la URL interna directamente.

**(A) Avatar → metadatos de la nube (AWS IMDSv1)**

```http
POST /api/import/avatar HTTP/1.1
Host: api.victima.com
Authorization: Bearer eyJhbGciOi...   (token de un usuario normal)
Content-Type: application/json

{ "url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/" }
```

La respuesta trae el nombre del rol. Un segundo pedido a
`http://169.254.169.254/latest/meta-data/iam/security-credentials/<rol>` devuelve
`AccessKeyId`, `SecretAccessKey` y `Token`: el atacante pasa a tener las credenciales del servidor.

> Matiz: Azure (`Metadata: true`) y GCP (`Metadata-Flavor: Google`) exigen una cabecera que el
> atacante no controla en este endpoint, así que el ataque directo funciona sobre todo contra
> **AWS con IMDSv1**. Esto justifica IMDSv2 (punto 7), pero no reemplaza a la validación.

**(A) Avatar → servicio interno**

```http
POST /api/import/avatar HTTP/1.1
Host: api.victima.com
Authorization: Bearer eyJhbGciOi...
Content-Type: application/json

{ "url": "http://10.0.0.5:8080/admin" }
```

El HTML del panel de administración vuelve con `Content-Type: text/html`, servido desde el
origen de la API.

**(B) Webhook → servicio interno (POST que cambia estado)**

```http
POST /api/import/webhook HTTP/1.1
Host: api.victima.com
Authorization: Bearer eyJhbGciOi...
Content-Type: application/json

{ "url": "http://10.0.0.5:8080/admin" }
```

Respuesta: `{ "status": 200, "body": "<html>...panel admin..." }`. Si el panel expone, por
ejemplo, `POST /admin/cache/flush` o `/admin/users/1/promote`, el POST se ejecuta con la
identidad de red del servidor.

**(B) Webhook → metadatos**

```http
POST /api/import/webhook HTTP/1.1
Host: api.victima.com
Authorization: Bearer eyJhbGciOi...
Content-Type: application/json

{ "url": "http://169.254.169.254/latest/meta-data/" }
```

IMDS está pensado para GET, así que el POST directo puede devolver un 405. Aun así ya filtra
información (`status` confirma que IMDS existe). Para leer de verdad, el atacante usa una
redirección: apunta a `http://atacante.com/r`, que responde `303 See Other` con
`Location: http://169.254.169.254/latest/meta-data/iam/security-credentials/`. `HttpClient`
**convierte el POST en GET** al seguir 301/302/303, y `body` trae las credenciales.

---

## 2. Qué tiene de peligroso `HttpClient` por defecto

### a) Sigue redirecciones automáticamente

`SocketsHttpHandler.AllowAutoRedirect` es `true` por defecto, con hasta 50 saltos.
**La validación ve solo la URL inicial; la conexión final va a donde diga el `Location`.**

- Validación ingenua: "el host está permitido y resuelve a IP pública".
- Bypass: `https://atacante.com/x` (o un *open redirect* en un host permitido,
  `https://cdn.ejemplo.com/redirect?to=...`) responde `302 Location: https://10.0.0.5:8443/admin`.
  El validador aprueba el primer salto y `HttpClient` sigue el segundo sin preguntar.
- Agravante: en 301/302/303 un POST se convierte en GET (lo que se vio en el ataque a IMDS por el webhook).
- Nota sobre .NET: no sigue redirecciones de **HTTPS → HTTP**. Exigir `https` ya corta
  `https://x → http://169.254.169.254`, pero **no** corta redirecciones a servicios internos
  que usan HTTPS, ni la cadena completa si la validación también acepta `http`.

### b) Acepta cualquier esquema que soporte

- `HttpClient`/`SocketsHttpHandler` acepta `http` y `https`. `http` significa texto plano, y
  justamente IMDS, los paneles de administración, Redis-over-HTTP y Elasticsearch suelen
  escuchar en HTTP plano dentro de la red.
- En otras pilas el problema es mayor: `WebRequest.Create` (.NET Framework) acepta `file://`
  y `ftp://`, y libcurl acepta `gopher://` y `dict://`, con los que se pueden fabricar bytes
  TCP arbitrarios contra Redis, SMTP o Memcached.
- Bypass de una validación ingenua: si solo se valida el host y no el esquema,
  `file:///etc/passwd` o `http://...` pasan. Las comprobaciones sobre el texto crudo
  (`url.StartsWith("https://")`, `Contains("https")`) se rompen con espacios o mayúsculas
  delante, o con `http://atacante.com/?x=https://`. Por eso se exige `Uri.TryCreate` y luego
  `uri.Scheme == "https"` sobre el objeto ya parseado.

### c) Resuelve el DNS en el momento de conectar

`HttpClient` recibe un **nombre**, no una IP, y lo resuelve recién al abrir el socket.

- Validación ingenua 1, que solo mira el texto del host ("no es `localhost` ni empieza con `10.`"):
  `localtest.me`, `169.254.169.254.nip.io` o un registro A propio del atacante que apunte
  a `10.0.0.5` pasan sin problema.
- Validación ingenua 2, que resuelve el DNS, comprueba la IP y después llama a `GetAsync(url)`:
  `HttpClient` vuelve a resolver. Con **DNS rebinding** (TTL 0, el servidor DNS del atacante
  responde primero `93.184.216.34` y después `10.0.0.5`) la segunda resolución da otra IP.
  Es la ventana TOCTOU del punto 5.
- Varios registros A: el validador comprueba el primero (público) y el *socket* intenta
  otro (privado).

---

## 3. `UrlGuard`

Diseño:

- `ValidateAsync` aplica **en orden** (a) → (e) y devuelve la URI **y la IP validada**, que
  después se "fija" (*pin*) en la petición para que la conexión vaya exactamente a esa IP.
  Devuelve un `record` en lugar de solo `IPAddress` porque el llamador necesita las dos cosas.
- `ResolvePublicAsync`, `IsAllowedHost`, `Normalize` e `IsPublic` son públicos porque los
  reutiliza `ConnectCallback`.
- **Falla cerrado**: si falta la configuración, la lista blanca queda vacía y se rechaza todo.
- Si **cualquiera** de las IPs resueltas no es pública, se rechaza el host entero.

### `UrlGuard.cs`

```csharp
using System.Net;
using System.Net.Sockets;

/// <summary>Motivo interno del rechazo. Se loguea; NUNCA se devuelve al cliente.</summary>
public sealed class UrlRejectedException : Exception
{
    public UrlRejectedException(string reason) : base(reason) { }
}

public sealed record ValidatedTarget(Uri Uri, IPAddress Address);

public sealed class UrlGuard
{
    private const int MaxUrlLength = 2048;
    private readonly HashSet<string> _allowedHosts;

    public UrlGuard(IConfiguration config)
    {
        // Fail-closed: sin configuración, la lista queda vacía y se rechaza todo.
        var hosts = config.GetSection("Outbound:AllowedHosts").Get<string[]>() ?? Array.Empty<string>();
        _allowedHosts = hosts
            .Select(NormalizeHost)
            .Where(h => h.Length > 0)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    public async Task<ValidatedTarget> ValidateAsync(string? rawUrl, CancellationToken ct)
    {
        // (a) URL absoluta y esquema https únicamente
        if (string.IsNullOrWhiteSpace(rawUrl) || rawUrl.Length > MaxUrlLength)
            throw new UrlRejectedException("URL vacía o demasiado larga");

        if (!Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out var uri))
            throw new UrlRejectedException("URL no absoluta o mal formada");

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal))
            throw new UrlRejectedException($"Esquema no permitido: {uri.Scheme}");

        // (b) Sin credenciales embebidas (https://user:pass@host/)
        if (!string.IsNullOrEmpty(uri.UserInfo))
            throw new UrlRejectedException("La URL contiene credenciales embebidas");

        // (c) Host en lista BLANCA. Se exige un nombre DNS (no IP literal) y el puerto estándar.
        if (uri.HostNameType != UriHostNameType.Dns)
            throw new UrlRejectedException("El host debe ser un nombre DNS, no una IP literal");

        var host = NormalizeHost(uri.IdnHost); // IdnHost = forma punycode, evita trucos Unicode
        if (!_allowedHosts.Contains(host))
            throw new UrlRejectedException($"Host fuera de la lista blanca: {host}");

        if (!uri.IsDefaultPort) // solo 443: impide usar un host permitido para escanear puertos
            throw new UrlRejectedException($"Puerto no permitido: {uri.Port}");

        // (d) + (e) Resolver DNS, normalizar IPv4-mapeada y rechazar IPs no públicas
        var ip = await ResolvePublicAsync(host, ct);

        return new ValidatedTarget(uri, ip);
    }

    public bool IsAllowedHost(string host) => _allowedHosts.Contains(NormalizeHost(host));

    /// <summary>
    /// Resuelve el host y exige que TODAS las direcciones sean públicas.
    /// Devuelve la dirección (normalizada) a la que hay que conectar.
    /// </summary>
    public async Task<IPAddress> ResolvePublicAsync(string host, CancellationToken ct)
    {
        IPAddress[] addresses;
        try
        {
            addresses = await Dns.GetHostAddressesAsync(host, ct);
        }
        catch (SocketException ex)
        {
            throw new UrlRejectedException($"DNS no resuelve '{host}': {ex.SocketErrorCode}");
        }

        if (addresses.Length == 0)
            throw new UrlRejectedException($"DNS sin respuestas para '{host}'");

        // (e) ::ffff:127.0.0.1 -> 127.0.0.1 ANTES de comprobar
        var normalized = addresses.Select(Normalize).ToArray();

        // (d) Si alguna IP no es pública, se rechaza el host completo
        var bad = normalized.FirstOrDefault(a => !IsPublic(a));
        if (bad is not null)
            throw new UrlRejectedException($"'{host}' resuelve a una IP no pública: {bad}");

        return normalized.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
               ?? normalized[0];
    }

    /// <summary>(e) Convierte ::ffff:a.b.c.d en a.b.c.d.</summary>
    public static IPAddress Normalize(IPAddress ip) =>
        ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    /// <summary>
    /// true solo para unicast global enrutable. false para loopback, privadas, link-local,
    /// CGNAT, multicast, no especificadas, de documentación, reservadas, ULA, etc.
    /// </summary>
    public static bool IsPublic(IPAddress ip)
    {
        ip = Normalize(ip); // (e) defensa en profundidad

        if (IPAddress.IsLoopback(ip))
            return false;

        switch (ip.AddressFamily)
        {
            case AddressFamily.InterNetwork:
            {
                Span<byte> b = stackalloc byte[4];
                ip.TryWriteBytes(b, out _);

                return !(
                    b[0] == 0 ||                                   // 0.0.0.0/8  (incluye 0.0.0.0 no especificada)
                    b[0] == 10 ||                                  // 10.0.0.0/8 privada
                    b[0] == 127 ||                                 // 127.0.0.0/8 loopback
                    (b[0] == 100 && (b[1] & 0xC0) == 64) ||        // 100.64.0.0/10 CGNAT
                    (b[0] == 169 && b[1] == 254) ||                // 169.254.0.0/16 link-local (IMDS)
                    (b[0] == 172 && (b[1] & 0xF0) == 16) ||        // 172.16.0.0/12 privada
                    (b[0] == 192 && b[1] == 0 && b[2] == 0) ||     // 192.0.0.0/24 IETF
                    (b[0] == 192 && b[1] == 0 && b[2] == 2) ||     // 192.0.2.0/24 TEST-NET-1
                    (b[0] == 192 && b[1] == 88 && b[2] == 99) ||   // 192.88.99.0/24 relay 6to4
                    (b[0] == 192 && b[1] == 168) ||                // 192.168.0.0/16 privada
                    (b[0] == 198 && (b[1] & 0xFE) == 18) ||        // 198.18.0.0/15 benchmarking
                    (b[0] == 198 && b[1] == 51 && b[2] == 100) ||  // 198.51.100.0/24 TEST-NET-2
                    (b[0] == 203 && b[1] == 0 && b[2] == 113) ||   // 203.0.113.0/24 TEST-NET-3
                    b[0] >= 224);                                  // 224/4 multicast, 240/4 reservada, broadcast
            }

            case AddressFamily.InterNetworkV6:
            {
                if (ip.Equals(IPAddress.IPv6Any) ||               // :: no especificada
                    ip.IsIPv6LinkLocal ||                          // fe80::/10
                    ip.IsIPv6SiteLocal ||                          // fec0::/10 (obsoleta)
                    ip.IsIPv6Multicast ||                          // ff00::/8
                    ip.IsIPv6UniqueLocal)                          // fc00::/7 ULA
                    return false;

                Span<byte> b = stackalloc byte[16];
                ip.TryWriteBytes(b, out _);

                // Solo unicast global 2000::/3. Así quedan afuera de una vez ::/96 (IPv4-compatible),
                // 64:ff9b::/96 (NAT64), 100::/64 (discard) y cualquier rango no asignado.
                if ((b[0] & 0xE0) != 0x20)
                    return false;

                if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8) // 2001:db8::/32 documentación
                    return false;

                if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00) // 2001::/32 Teredo
                    return false;

                if (b[0] == 0x20 && b[1] == 0x02)                                  // 2002::/16 6to4: IPv4 embebida
                    return IsPublic(new IPAddress(b.Slice(2, 4)));

                return true;
            }

            default:
                return false; // cualquier otra familia: no
        }
    }

    private static string NormalizeHost(string host) =>
        host.Trim().TrimEnd('.').ToLowerInvariant(); // "CDN.ejemplo.com." == "cdn.ejemplo.com"
}
```

### `appsettings.json`

```json
{
  "Outbound": {
    "AllowedHosts": [ "cdn.ejemplo.com", "api.partner-seguro.com" ]
  }
}
```

> Ojo: **no** confundir con la clave raíz `"AllowedHosts"` de ASP.NET Core, que filtra la
> cabecera `Host` de las peticiones **entrantes**. Esta lista controla el tráfico **saliente**.
> En producción conviene tener una lista por caso de uso (`Outbound:Avatar:AllowedHosts`,
> `Outbound:Webhook:AllowedHosts`) para que el CDN de imágenes no sea un destino de POST válido.

---

## 4. `HttpClient` seguro en `Program.cs`

Lo que hace cada pieza:

| Ajuste | Para qué |
|--------|----------|
| `AllowAutoRedirect = false` | Las redirecciones se siguen **a mano** en `OutboundFetcher`, revalidando cada salto con `UrlGuard` (máximo 3). |
| `Timeout = 5 s` + `ConnectTimeout = 3 s` | Corta conexiones colgadas. |
| Plazo total con `CancelAfter` en el fetcher | Con `ResponseHeadersRead`, `HttpClient.Timeout` **no cubre la lectura del cuerpo**; sin esto, un goteo lento (*slowloris*) lo esquiva. |
| `MaxResponseContentBufferSize` + lectura con tope | Límite de tamaño (también comprueba `Content-Length` antes de leer). |
| `MaxResponseHeadersLength = 16` (KB) | Evita cabeceras gigantes. |
| `AutomaticDecompression = None` | Sin bombas de descompresión. |
| `UseProxy = false` | Si hubiera `HTTPS_PROXY` en el entorno, `ConnectCallback` conectaría al **proxy** y el proxy resolvería el nombre, salteando la validación de IP. (Si la organización usa un proxy de egreso, ese proxy pasa a ser la defensa de red; ver punto 7.) |
| `UseCookies = false` | Sin estado compartido entre usuarios. |
| `ConnectCallback` | **Conecta a la IP ya validada** que viaja en la petición (`PinnedIp`). Si no viene, resuelve y valida en el mismo lugar donde conecta. Nunca deja que el sistema vuelva a resolver por su cuenta. |
| Rate limiting por usuario | Limita el escaneo y el abuso del oráculo. |

### `OutboundOptions.cs`

```csharp
using System.Net;

public static class OutboundOptions
{
    public const string ClientName = "outbound";

    /// <summary>IP validada por UrlGuard que ConnectCallback debe usar.</summary>
    public static readonly HttpRequestOptionsKey<IPAddress> PinnedIp = new("Outbound.PinnedIp");
}
```

### `Program.cs`

```csharp
using System.Net;
using System.Net.Sockets;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.RateLimiting;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
// builder.Services.AddDbContext<AppDbContext>(...);
// builder.Services.AddAuthentication(...).AddJwtBearer(...);
builder.Services.AddAuthorization();

builder.Services.AddSingleton<UrlGuard>();
builder.Services.AddTransient<OutboundFetcher>();

builder.Services.AddHttpClient(OutboundOptions.ClientName, c =>
    {
        c.Timeout = TimeSpan.FromSeconds(5);                      // timeout corto
        c.MaxResponseContentBufferSize = 2 * 1024 * 1024;         // tope 2 MB si se bufferiza
        c.DefaultRequestHeaders.UserAgent.ParseAdd("MiApp-Importer/1.0");
    })
    .ConfigurePrimaryHttpMessageHandler(sp =>
    {
        var guard = sp.GetRequiredService<UrlGuard>();

        return new SocketsHttpHandler
        {
            AllowAutoRedirect = false,                            // cada salto se valida a mano
            UseProxy = false,                                     // el proxy re-resolvería el DNS
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = TimeSpan.FromSeconds(3),
            MaxResponseHeadersLength = 16,                        // KB
            MaxConnectionsPerServer = 10,
            PooledConnectionLifetime = TimeSpan.FromMinutes(1),

            // Defensa contra DNS rebinding / TOCTOU: se conecta a la IP YA validada.
            ConnectCallback = async (context, ct) =>
            {
                var host = context.DnsEndPoint.Host;

                // Defensa en profundidad: solo hosts de la lista blanca
                if (!guard.IsAllowedHost(host))
                    throw new UrlRejectedException($"ConnectCallback: host no permitido {host}");

                // 1) IP fijada por UrlGuard.ValidateAsync (camino normal)
                // 2) Si no vino, se resuelve y valida AQUÍ, en el mismo paso en que se conecta
                if (!context.InitialRequestMessage.Options.TryGetValue(OutboundOptions.PinnedIp, out var ip)
                    || ip is null)
                {
                    ip = await guard.ResolvePublicAsync(host, ct);
                }

                ip = UrlGuard.Normalize(ip);
                if (!UrlGuard.IsPublic(ip))
                    throw new UrlRejectedException($"ConnectCallback: IP no pública {ip}");

                var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
                {
                    NoDelay = true
                };
                try
                {
                    // Se conecta a la IP, NO al nombre: no hay segunda resolución DNS.
                    await socket.ConnectAsync(new IPEndPoint(ip, context.DnsEndPoint.Port), ct);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            }
        };
    });

// Rate limit por usuario para los endpoints que hacen peticiones salientes
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.AddPolicy("outbound", ctx => RateLimitPartition.GetFixedWindowLimiter(
        partitionKey: ctx.User.Identity?.Name ?? ctx.Connection.RemoteIpAddress?.ToString() ?? "anon",
        factory: _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 10,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0
        }));
});

var app = builder.Build();

app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();          // después de la autenticación, para poder particionar por usuario
app.MapControllers();

app.Run();
```

> **TLS se mantiene intacto.** `ConnectCallback` solo entrega el *stream* TCP. El handshake
> TLS lo hace después `SocketsHttpHandler`, con SNI y validación del certificado contra el
> **nombre** de la URI (`cdn.ejemplo.com`). Conectar por IP no debilita la verificación del
> certificado; al contrario, si el atacante redirige el DNS a una IP suya, el certificado no valida.

### `OutboundFetcher.cs` (redirecciones validadas salto a salto y tope de tamaño)

```csharp
using System.Net;

/// <summary>Error de salida. El mensaje es INTERNO (para logs), nunca para el cliente.</summary>
public sealed class OutboundFetchException : Exception
{
    public OutboundFetchException(string reason, Exception? inner = null) : base(reason, inner) { }
}

public sealed record FetchResult(HttpStatusCode StatusCode, string? MediaType, byte[] Body);

public sealed class OutboundFetcher
{
    private const int MaxRedirects = 3;
    private static readonly TimeSpan TotalDeadline = TimeSpan.FromSeconds(8);

    private readonly IHttpClientFactory _factory;
    private readonly UrlGuard _guard;

    public OutboundFetcher(IHttpClientFactory factory, UrlGuard guard)
    {
        _factory = factory;
        _guard = guard;
    }

    public async Task<FetchResult> SendAsync(
        HttpMethod method,
        string? rawUrl,
        Func<HttpContent>? contentFactory,
        long maxBytes,
        bool followRedirects,
        CancellationToken ct)
    {
        // Plazo TOTAL (headers + cuerpo); HttpClient.Timeout no cubre el cuerpo con ResponseHeadersRead
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TotalDeadline);

        var client = _factory.CreateClient(OutboundOptions.ClientName);
        var currentUrl = rawUrl;

        try
        {
            for (var hop = 0; hop <= MaxRedirects; hop++)
            {
                // Cada salto pasa por (a)..(e) de nuevo
                var target = await _guard.ValidateAsync(currentUrl, cts.Token);

                using var request = new HttpRequestMessage(method, target.Uri)
                {
                    Content = contentFactory?.Invoke()
                };
                request.Options.Set(OutboundOptions.PinnedIp, target.Address); // pin para ConnectCallback

                using var response = await client.SendAsync(
                    request, HttpCompletionOption.ResponseHeadersRead, cts.Token);

                if (IsRedirect(response.StatusCode))
                {
                    if (!followRedirects)
                        throw new OutboundFetchException($"Redirección no permitida ({(int)response.StatusCode})");

                    var location = response.Headers.Location
                        ?? throw new OutboundFetchException("Redirección sin Location");

                    currentUrl = (location.IsAbsoluteUri ? location : new Uri(target.Uri, location)).AbsoluteUri;
                    continue; // se revalida en la próxima vuelta
                }

                var body = await ReadLimitedAsync(response, maxBytes, cts.Token);
                return new FetchResult(response.StatusCode, response.Content.Headers.ContentType?.MediaType, body);
            }

            throw new OutboundFetchException("Demasiadas redirecciones");
        }
        catch (OutboundFetchException) { throw; }
        catch (UrlRejectedException ex)          { throw new OutboundFetchException("URL rechazada: " + ex.Message, ex); }
        catch (HttpRequestException ex)          { throw new OutboundFetchException("Error HTTP/red: " + ex.Message, ex); }
        catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
                                                 { throw new OutboundFetchException("Timeout", ex); }
        catch (IOException ex)                   { throw new OutboundFetchException("Error de E/S: " + ex.Message, ex); }
    }

    private static bool IsRedirect(HttpStatusCode code) =>
        code is HttpStatusCode.MovedPermanently or HttpStatusCode.Found or HttpStatusCode.SeeOther
             or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect;

    private static async Task<byte[]> ReadLimitedAsync(HttpResponseMessage response, long maxBytes, CancellationToken ct)
    {
        if (response.Content.Headers.ContentLength is long declared && declared > maxBytes)
            throw new OutboundFetchException($"Content-Length {declared} excede el tope {maxBytes}");

        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        int read;
        while ((read = await stream.ReadAsync(chunk, ct)) > 0)
        {
            // Content-Length puede mentir o faltar (chunked): se cuenta lo que llega de verdad
            if (buffer.Length + read > maxBytes)
                throw new OutboundFetchException($"Respuesta excede el tope de {maxBytes} bytes");
            buffer.Write(chunk, 0, read);
        }
        return buffer.ToArray();
    }
}
```

---

## 5. La ventana TOCTOU y cómo la cierra `ConnectCallback`

**TOCTOU** (*Time Of Check to Time Of Use*): lo que se **comprueba** no es lo que se **usa**.

Patrón vulnerable:

```csharp
var ips = await Dns.GetHostAddressesAsync(uri.Host);   // CHECK: resolución #1
if (ips.All(IsPublic))
    await _http.GetAsync(uri);                         // USE: HttpClient resuelve otra vez (#2)
```

Se valida el **resultado de la resolución #1**, pero se conecta con el **resultado de la
resolución #2**. Son dos consultas DNS independientes, y entre ellas el atacante controla la respuesta:

```
Atacante controla rebind.atacante.com (DNS autoritativo propio, TTL = 0)

 t0  UrlGuard  -> DNS: rebind.atacante.com ?  -> 93.184.216.34   ✔ pública, pasa
 t1  HttpClient-> DNS: rebind.atacante.com ?  -> 169.254.169.254 ✘ nadie la vuelve a mirar
 t2  socket.Connect(169.254.169.254:443)      -> SSRF
```

Con TTL 0 no hay caché que ayude, y la caché del sistema operativo o de `HttpClient` no es
una garantía de seguridad. Lo mismo pasa con varios registros A/AAAA (el validador mira uno y
el *socket* prueba otro) y con conexiones agrupadas (*pooled*) que se reabren minutos después.

**Cómo la cierra `ConnectCallback`.** `SocketsHttpHandler` ya no abre el *socket* por su
cuenta: delega en nuestro *callback*, que recibe el `DnsEndPoint` (nombre y puerto) y la
petición original. Nosotros:

1. Tomamos la **IP exacta** que validó `UrlGuard` (viaja en `request.Options` como
   `PinnedIp`), o bien resolvemos y validamos **dentro del callback**.
2. La volvemos a pasar por `IsPublic` (defensa en profundidad).
3. Conectamos el *socket* a `new IPEndPoint(ip, port)`, **una IP y no un nombre**.

Así, comprobación y uso operan sobre **el mismo valor** en memoria. Ya no hay una segunda
resolución que el atacante pueda envenenar. Además, como cada salto de redirección crea un
`HttpRequestMessage` nuevo con su propia IP fijada, la protección vale para toda la cadena.
Y si el DNS apunta a una IP del atacante haciéndose pasar por un host permitido, TLS falla
porque el certificado no corresponde.

---

## 6. Endpoint corregido, validación de imagen y errores genéricos

### `ImageValidator.cs`

```csharp
public static class ImageValidator
{
    // SVG queda EXCLUIDO a propósito: es XML y puede llevar <script>.
    private static readonly HashSet<string> AllowedTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "image/png", "image/jpeg", "image/gif", "image/webp"
    };

    /// <summary>Detecta el tipo REAL por la firma (magic bytes).</summary>
    public static string? DetectMediaType(ReadOnlySpan<byte> d)
    {
        if (d.Length >= 8 && d[..8].SequenceEqual(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }))
            return "image/png";
        if (d.Length >= 3 && d[0] == 0xFF && d[1] == 0xD8 && d[2] == 0xFF)
            return "image/jpeg";
        if (d.Length >= 6 && (d[..6].SequenceEqual("GIF87a"u8) || d[..6].SequenceEqual("GIF89a"u8)))
            return "image/gif";
        if (d.Length >= 12 && d[..4].SequenceEqual("RIFF"u8) && d[8..12].SequenceEqual("WEBP"u8))
            return "image/webp";
        return null;
    }

    /// <summary>El Content-Type declarado y la firma de bytes tienen que coincidir.</summary>
    public static bool TryValidate(string? declaredMediaType, byte[] data, out string mediaType)
    {
        mediaType = string.Empty;

        var declared = declaredMediaType?.Trim().ToLowerInvariant();
        if (declared == "image/jpg") declared = "image/jpeg";   // alias frecuente

        if (declared is null || !AllowedTypes.Contains(declared))
            return false;

        var detected = DetectMediaType(data);
        if (detected is null || !string.Equals(detected, declared, StringComparison.OrdinalIgnoreCase))
            return false;

        mediaType = detected; // se devuelve el tipo DETECTADO, nunca el que mandó el servidor remoto
        return true;
    }
}
```

> Mejora recomendada: **re-codificar** la imagen (por ejemplo con ImageSharp: decodificar,
> limitar dimensiones y volver a codificar a PNG o JPEG). Así se descartan políglotas
> (un archivo que es imagen y HTML a la vez), metadatos EXIF (geolocalización) y cargas ocultas.

### `ImportController.cs` (código corregido)

```csharp
using System.ComponentModel.DataAnnotations;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

[Authorize]
[ApiController]
[Route("api/[controller]")]
[EnableRateLimiting("outbound")]
public class ImportController : ControllerBase
{
    private const long MaxAvatarBytes  = 2 * 1024 * 1024; // 2 MB
    private const long MaxWebhookBytes = 4 * 1024;        // solo se lee para descartarlo

    private const string AvatarError  = "No se pudo importar la imagen desde la URL indicada.";
    private const string WebhookError = "No se pudo verificar el webhook en la URL indicada.";

    private readonly OutboundFetcher _fetcher;
    private readonly AppDbContext _db;
    private readonly ILogger<ImportController> _logger;

    public ImportController(OutboundFetcher fetcher, AppDbContext db, ILogger<ImportController> logger)
    {
        _fetcher = fetcher;
        _db = db;
        _logger = logger;
    }

    // (A) POST /api/import/avatar
    [HttpPost("avatar")]
    [RequestSizeLimit(4 * 1024)]
    public async Task<IActionResult> ImportAvatar([FromBody] ImportDto dto, CancellationToken ct)
    {
        try
        {
            var result = await _fetcher.SendAsync(
                HttpMethod.Get, dto.Url, contentFactory: null,
                maxBytes: MaxAvatarBytes, followRedirects: true, ct);

            if ((int)result.StatusCode is < 200 or > 299)
                return Failure(AvatarError, $"estado remoto {(int)result.StatusCode}", dto.Url);

            if (!ImageValidator.TryValidate(result.MediaType, result.Body, out var mediaType))
                return Failure(AvatarError, $"no es imagen válida (declarado: {result.MediaType})", dto.Url);

            // Idealmente: re-codificar y GUARDAR como avatar del usuario, devolviendo solo un id o una URL propia.
            Response.Headers["X-Content-Type-Options"] = "nosniff";
            Response.Headers["Content-Security-Policy"] = "default-src 'none'";
            return File(result.Body, mediaType);
        }
        catch (OutboundFetchException ex)
        {
            return Failure(AvatarError, ex.Message, dto.Url);
        }
    }

    // (B) POST /api/import/webhook
    [HttpPost("webhook")]
    [RequestSizeLimit(4 * 1024)]
    public async Task<IActionResult> RegisterWebhook([FromBody] ImportDto dto, CancellationToken ct)
    {
        try
        {
            var result = await _fetcher.SendAsync(
                HttpMethod.Post, dto.Url,
                contentFactory: () => JsonContent.Create(new { ping = true }),
                maxBytes: MaxWebhookBytes, followRedirects: false, ct);   // webhook: sin redirecciones

            if ((int)result.StatusCode is < 200 or > 299)
                return Failure(WebhookError, $"estado remoto {(int)result.StatusCode}", dto.Url);

            // Persistir el webhook (depende del modelo de AppDbContext), p. ej.:
            // _db.Webhooks.Add(new Webhook { UserId = User.Identity!.Name!, Url = dto.Url });
            // await _db.SaveChangesAsync(ct);

            // NO se devuelve ni el status ni el body remoto.
            return Ok(new { registered = true });
        }
        catch (OutboundFetchException ex)
        {
            return Failure(WebhookError, ex.Message, dto.Url);
        }
    }

    /// <summary>Respuesta única e indistinguible para TODOS los fallos; el detalle va solo al log.</summary>
    private IActionResult Failure(string publicMessage, string internalReason, string? url)
    {
        _logger.LogWarning("Importación saliente rechazada. Usuario={User} Url={Url} Motivo={Reason}",
            User.Identity?.Name, url, internalReason);

        return Problem(statusCode: StatusCodes.Status422UnprocessableEntity, title: publicMessage);
    }
}

public record ImportDto([property: Required, MaxLength(2048)] string Url);
```

> Para los webhooks: cada **entrega** posterior también tiene que pasar por `OutboundFetcher`.
> Validar solo al registrar no alcanza, porque el DNS del dominio puede cambiar días después.

### Qué cambió frente al original

| Antes | Ahora |
|-------|-------|
| Devuelve el cuerpo crudo con el `Content-Type` remoto | Solo PNG/JPEG/GIF/WebP, con `Content-Type` y firma coincidentes, tipo detectado, `nosniff` y CSP |
| El webhook devuelve `status` y `body` | Devuelve solo `{ registered: true }` |
| Excepciones sin capturar (500 con detalles) | Un único `422` genérico; el motivo real va al log |
| Sin límites | Tope de tamaño, timeout total, rate limit y tope de tamaño de la petición |

### ¿Por qué distinguir "conexión rechazada" de "timeout" ayuda al atacante?

Porque convierte el endpoint en un **escáner de puertos y hosts de la red interna**, aunque
nunca se le devuelva el cuerpo (SSRF ciego):

| Respuesta observada | Qué deduce el atacante |
|---------------------|------------------------|
| "Connection refused" (rápido, RST) | El **host existe** y está vivo, pero ese **puerto está cerrado**. |
| "Timeout" (lento) | No hay host en esa IP, o un firewall descarta los paquetes. |
| 200 / 401 / 404 / error TLS | **Puerto abierto** y hay un servicio; incluso se puede identificar cuál. |

Iterando `10.0.0.1–254 × {22, 80, 443, 3306, 5432, 6379, 8080, 9200}` el atacante dibuja el
mapa de la red y después elige objetivos para SSRF, o para otro vector de ataque. Por eso todos
los fallos devuelven **el mismo mensaje y el mismo código**.

Notas:

- También hay un canal de **tiempos** (rechazo ≈ ms, timeout ≈ 5 s). Con esta corrección pierde
  casi todo su valor, porque las IPs internas se rechazan en `UrlGuard` **antes** de cualquier
  conexión, y solo se llega a hosts de la lista blanca en el puerto 443. El rate limiting hace
  inviable el resto. Si se quiere ir más lejos, se puede igualar el tiempo mínimo de respuesta.
- El mensaje de la excepción (`10.0.0.5:8080`) y los *stack traces* en desarrollo también son
  filtraciones de información; por eso solo van al log.

---

## 7. Por qué siguen haciendo falta las defensas de red

La validación en código es **una** capa. La defensa en profundidad parte de suponer que esa
capa va a fallar:

1. **El código tiene bugs y se olvida.** Mañana alguien agrega otro `HttpClient` sin el
   handler seguro, una librería de PDF descarga imágenes de un HTML, un parser XML resuelve
   entidades externas (XXE → SSRF), o una dependencia hace sus propias peticiones. `UrlGuard`
   no protege lo que no pasa por él.
2. **Los parsers no coinciden.** Diferencias entre cómo valida `Uri` y cómo interpreta la URL
   otro componente (proxy, librería, otra versión de .NET) son una fuente clásica de bypass.
   La red no interpreta URLs: filtra IPs y puertos.
3. **Rangos que no previmos.** Nuevos rangos de la nube, IPv6 de la VPC o servicios internos
   con IP "pública" (por ejemplo, endpoints privados que resuelven a rangos públicos del
   proveedor). La lista de `IsPublic` no conoce la topología real; el firewall sí.

Controles:

- **Firewall o security group de salida (*egress*) con lista blanca.** El servidor de la API
  solo puede salir a los destinos necesarios, idealmente a través de un **proxy de egreso**
  (Squid, Envoy, un NAT con reglas) que aplique la misma lista blanca y registre todo.
  Con eso, aunque el código falle, `10.0.0.5:8080` y `169.254.169.254` no son alcanzables.
- **Segmentación.** El servicio expuesto a Internet no debería tener ruta hacia paneles de
  administración, bases de datos ajenas ni la red de gestión. `10.0.0.5:8080/admin` tendría que
  estar en otro segmento, y además con **su propia autenticación**: "está en la red interna"
  no es un control de acceso.
- **IMDSv2 en AWS** (`HttpTokens=required`). Exige un token que se obtiene con `PUT` y la
  cabecera `X-aws-ec2-metadata-token-ttl-seconds`, y que se envía en otra cabecera. Una SSRF
  típica (GET o POST sin control de cabeceras) no lo puede conseguir. Además, con
  `HttpPutResponseHopLimit=1` el token no cruza un salto de red (contenedores o proxies). En
  Azure y GCP, las cabeceras obligatorias cumplen un papel parecido; si la aplicación no usa
  IMDS, conviene **bloquear 169.254.169.254** por firewall o iptables directamente.
- **Mínimo privilegio en el rol de la instancia.** Si igual se filtran credenciales, que no sirvan para mucho.
- **Monitoreo.** Alertas por conexiones de salida a rangos privados o a IMDS desde la API, y por
  picos de `422` en `/api/import/*`, porque pueden indicar a alguien escaneando.

Resumen: **el código decide qué *debería* pedir la aplicación; la red garantiza qué *puede*
pedir.** Hacen falta las dos cosas.


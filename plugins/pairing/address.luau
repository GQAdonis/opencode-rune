--!strict
-- The address a user types to pair through an HTTPS address they already have (Tailscale Serve,
-- a reverse proxy): one check from the typed text to the address and its origin, or the reason
-- it is refused. It follows the CLI's `parseServerURL` (`packages/cli/src/services/service-urls.ts`)
-- for `opencode pair --url`: no user name or password, no query, no fragment, trailing slashes
-- removed, any path kept, as `new URL(value).href` writes it (scheme and host lower case, the
-- default port dropped). Unlike the CLI it takes only `https://`, as issue
-- anomalyco/opencode-rune#1565 asks: the scanning device must reach this machine over TLS.
-- Luau has no IDNA (punycode), which `new URL` would apply to a host, so a host with characters
-- outside ASCII is refused rather than written differently from the CLI. Dot segments
-- (`/./`, `/../`) in a path are kept as typed.

local address = {}

export type Reason = "empty" | "scheme" | "host" | "credentials" | "query" | "fragment" | "whitespace" | "nonascii"

export type Result =
    { status: "accepted", address: string, origin: string }
    | { status: "refused", reason: Reason }

local function refused(reason: Reason): Result
    return { status = "refused", reason = reason }
end

-- What `new URL` percent-encodes in a path: `"`, `<`, `>`, a backtick, braces and every byte
-- outside ASCII. Spaces and control characters are refused before this.
local PATH_ENCODED = "[\"<>`{}\128-\255]"

local function encodePath(path: string): string
    -- A special scheme reads a backslash in the path as a slash.
    local slashed = string.gsub(path, "\\", "/")
    local encoded = string.gsub(slashed, PATH_ENCODED, function(c: string): string
        return string.format("%%%02X", string.byte(c))
    end)
    return encoded
end

-- The port as `new URL` keeps it: none for an empty or default (443) one; nil when it is no port.
local function portOf(text: string): string?
    if text == "" then
        return ""
    end
    local digits = string.match(text, "^:(%d*)$")
    if not digits then
        return nil
    end
    if digits == "" then
        return ""
    end
    local n = tonumber(digits)
    if not n or n > 65535 then
        return nil
    end
    return if n == 443 then "" else `:{n}`
end

function address.parse(text: string): Result
    local value = string.match(text, "^%s*(.-)%s*$") or ""
    if value == "" then
        return refused("empty")
    end
    if string.find(value, "[%s%c]") then
        return refused("whitespace")
    end
    local scheme, rest = string.match(value, "^(%a[%w+.-]*)://(.*)$")
    if not scheme or not rest or string.lower(scheme) ~= "https" then
        return refused("scheme")
    end
    if string.find(rest, "#", 1, true) then
        return refused("fragment")
    end
    if string.find(rest, "?", 1, true) then
        return refused("query")
    end
    local authority, path = string.match(rest, "^([^/\\]*)(.*)$")
    if not authority or not path then
        return refused("host")
    end
    if string.find(authority, "@", 1, true) then
        return refused("credentials")
    end
    if string.find(authority, "[\128-\255]") then
        return refused("nonascii")
    end
    local host: string?, portText: string?
    if string.sub(authority, 1, 1) == "[" then
        host, portText = string.match(authority, "^(%[[%x:.]+%])(.*)$")
    else
        host, portText = string.match(authority, "^([%w._-]*)(.*)$")
    end
    if not host or host == "" or not portText then
        return refused("host")
    end
    local port = portOf(portText)
    if not port then
        return refused("host")
    end
    local origin = `https://{string.lower(host)}{port}`
    local trimmed = string.gsub(encodePath(path), "/+$", "")
    return { status = "accepted", address = origin .. trimmed, origin = origin }
end

return address

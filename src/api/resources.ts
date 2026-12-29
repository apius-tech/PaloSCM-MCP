// Resource name → API path. Names and paths follow Palo Alto Networks' published
// NGFW OpenAPI specs; entries that answered 404/500 on a live tenant are left out.
const paths = <const T extends readonly string[]>(base: string, names: T) =>
  Object.fromEntries(names.map((name) => [name, `${base}/${name}`])) as Record<T[number], string>;

export const OBJECTS = paths("/config/objects/v1", [
  "addresses", "address-groups", "services", "service-groups", "tags", "applications", "application-filters",
  "application-groups", "external-dynamic-lists", "schedules", "regions", "dynamic-user-groups", "hip-objects",
  "hip-profiles", "log-forwarding-profiles", "syslog-server-profiles", "http-server-profiles",
] as const);

export const NETWORK = paths("/config/network/v1", [
  "zones", "ethernet-interfaces", "aggregate-interfaces", "layer2-subinterfaces", "layer3-subinterfaces",
  "loopback-interfaces", "tunnel-interfaces", "vlan-interfaces", "logical-routers", "ike-gateways", "ipsec-tunnels",
  "ike-crypto-profiles", "ipsec-crypto-profiles", "gre-tunnels", "dhcp-interfaces", "dns-proxies",
  "interface-management-profiles", "zone-protection-profiles", "lldp-profiles", "bgp-address-family-profiles",
  "bgp-auth-profiles", "bgp-filtering-profiles", "bgp-redistribution-profiles", "bgp-route-maps",
  "bgp-route-map-redistributions", "ospf-auth-profiles", "route-community-lists", "route-path-access-lists",
] as const);

export const SECURITY_PROFILES = paths("/config/security/v1", [
  "profile-groups", "anti-spyware-profiles", "vulnerability-protection-profiles", "wildfire-anti-virus-profiles",
  "url-access-profiles", "url-categories", "file-blocking-profiles", "dns-security-profiles", "data-filtering-profiles",
  "decryption-profiles", "decryption-exclusions", "ssl-decryption-settings", "dos-protection-profiles",
] as const);

export const DEVICE_SETTINGS = paths("/config/device/v1", [
  "general-settings", "management-interface", "service-settings", "service-route", "authentication-settings",
  "session-settings", "session-timeouts", "tcp-settings", "content-id-settings", "vpn-settings", "update-schedule",
  "motd-banner-settings", "ha-devices", "device-redistribution-collector",
] as const);

export const IDENTITY = paths("/config/identity/v1", [
  "authentication-profiles", "authentication-sequences", "authentication-portals", "ldap-server-profiles",
  "radius-server-profiles", "tacacs-server-profiles", "saml-server-profiles", "kerberos-server-profiles",
  "certificates", "certificate-profiles", "tls-service-profiles", "trusted-certificate-authorities", "local-users",
  "local-user-groups",
] as const);

export const RULEBASES = {
  security: "/config/security/v1/security-rules",
  nat: "/config/network/v1/nat-rules",
  decryption: "/config/security/v1/decryption-rules",
  "app-override": "/config/security/v1/app-override-rules",
  authentication: "/config/identity/v1/authentication-rules",
  pbf: "/config/network/v1/pbf-rules",
  qos: "/config/network/v1/qos-policy-rules",
  dos: "/config/security/v1/dos-protection-rules",
  sdwan: "/config/network/v1/sdwan-rules",
} as const;

export const MATCH_LISTS = ["system", "config", "userid", "globalprotect", "hipmatch", "iptag"] as const;
export const matchListPath = (name: (typeof MATCH_LISTS)[number]) => `/config/network/v1/${name}-match-list`;

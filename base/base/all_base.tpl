{% if request.target == "clash" %}

port: {{ default(global.clash.http_port, "7890") }}
socks-port: {{ default(global.clash.socks_port, "7891") }}
allow-lan: {{ default(global.clash.allow_lan, "true") }}
mode: rule
log-level: {{ default(global.clash.log_level, "info") }}
ipv6: true
external-controller: "{{ default(global.clash.external_controller, "127.0.0.1:9090") }}"
tcp-concurrent: true
unified-delay: true
dns:
  enable: true
  ipv6: false
  default-nameserver:
{% if default(request.clash.dns_system, "false") == "true" %}
    - system
{% endif %}
    - 180.76.76.76
    - 119.29.29.29
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  use-hosts: true
  proxy-server-nameserver:
{% if default(request.clash.dns_system, "false") == "true" %}
    - system
{% endif %}
    - 180.184.1.1
    - 'https://dns.alidns.com/dns-query'
  nameserver:
{% if default(request.clash.dns_system, "false") == "true" %}
    - system
{% endif %}
    - 180.184.1.1
    - 'https://dns.alidns.com/dns-query'
{% if local.clash.new_field_name == "true" %}
proxies: ~
proxy-groups: ~
rules: ~
{% else %}
Proxy: ~
Proxy Group: ~
Rule: ~
{% endif %}

{% endif %}

{% if request.target == "surge" %}
[General]
skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10, localhost, *.local
tun-excluded-routes = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12
dns-server = 119.29.29.29, 223.5.5.5
encrypted-dns-server = https://dns.alidns.com/dns-query
{% endif %}

{% if request.target == "quanx" %}
[general]
excluded_routes = 192.168.0.0/16, 172.16.0.0/12, 100.64.0.0/10, 10.0.0.0/8
network_check_url = https://www.apple.com/library/test/success.html
server_check_url = https://www.gstatic.com/generate_204
server_check_timeout = 5000
fallback_udp_policy = reject

[dns]
server = 119.29.29.29
server = 223.5.5.5
doh-server = https://dns.alidns.com/dns-query

[policy]

[server_local]

[filter_remote]

[filter_local]
{% endif %}

{% if request.target == "loon" %}
[General]
ip-mode = prefer-v4
ipv6-vif = auto
allow-wifi-access = false
skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10, localhost, *.local
bypass-tun = 10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.0.0.0/24,192.0.2.0/24,192.88.99.0/24,192.168.0.0/16,198.18.0.0/15,198.51.100.0/24,203.0.113.0/24,224.0.0.0/4,255.255.255.255/32
dns-server = system, 119.29.29.29, 223.5.5.5
doh-server = https://dns.alidns.com/dns-query
{% endif %}

{% if request.target == "surfboard" %}
[General]
skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10, localhost, *.local
ipv6 = false
dns-server = system, 223.5.5.5
encrypted-dns-server = https://dns.alidns.com/dns-query
{% endif %}

{% if request.target == "sssub" %}
{
  "route": "bypass-lan-china",
  "remote_dns": "dns.google",
  "ipv6": false,
  "metered": false,
  "proxy_apps": {
    "enabled": false,
    "bypass": true,
    "android_list": []
  },
  "udpdns": false
}
{% endif %}

{% if request.target == "singbox" %}
{
  "log": {
    "disabled": false,
    "level": "info",
    "timestamp": true
  },
  "dns": {
    "servers": [
      {
        "type": "local",
        "tag": "dns_resolver"
      },
      {
        "type": "https",
        "tag": "dns_direct",
        "server": "dns.alidns.com",
        "domain_resolver": "dns_resolver"
      },
      {
        "type": "https",
        "tag": "dns_proxy",
        "server": "1.1.1.1"
      }
    ],
    "rules": [
      {
        "rule_set": "geosite-cn",
        "action": "route",
        "server": "dns_direct"
      },
      {
        "rule_set": "geosite-geolocation-!cn",
        "invert": true,
        "action": "route",
        "server": "dns_direct"
      },
      {
        "action": "evaluate",
        "server": "dns_proxy"
      },
      {
        "match_response": true,
        "rule_set": "geoip-cn",
        "action": "route",
        "server": "dns_direct"
      },
      {
        "action": "respond"
      }
    ],
    "strategy": "prefer_ipv4",
    "final": "dns_direct"
  },
  "inbounds": [
    {
      "type": "tun",
      "tag": "tun-in",
      "stack": "system",
      "address": [
        "172.18.0.1/30",
        "fdfe:dcba:9876::1/126"
      ],
      "mtu": 9000,
      "auto_route": true,
      "strict_route": true,
      "platform": {
        "http_proxy": {
          "enabled": true,
          "server": "127.0.0.1",
          "server_port": 1082
        }
      }
    },
    {
      "type": "mixed",
      "listen": "127.0.0.1",
      "listen_port": 1082,
      "users": [],
      "tag": "mixed-in"
    },
    {
      "type": "socks",
      "tag": "socks-in",
      "listen": "127.0.0.1",
      "listen_port": 7888
    }
  ],
  "outbounds": [],
  "http_clients": [
    {
      "tag": "rules"
    }
  ],
  "route": {
    "default_domain_resolver": {
      "server": "dns_resolver",
      "strategy": "prefer_ipv4"
    },
    "rule_set": [
      {
        "type": "remote",
        "tag": "geoip-cn",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/cn.srs",
        "update_interval": "1d"
      },
      {
        "type": "remote",
        "tag": "geosite-geolocation-!cn",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/geolocation-!cn.srs",
        "update_interval": "1d"
      },
      {
        "type": "remote",
        "tag": "geosite-cn",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/cn.srs",
        "update_interval": "1d"
      }
    ],
    "rules": [
      {
        "action": "sniff"
      },
      {
        "protocol": "dns",
        "action": "hijack-dns"
      }
    ],
    "auto_detect_interface": true,
    "default_http_client": "rules"
  },
  "experimental": {
    "cache_file": {
      "enabled": true
    },
    "clash_api": {
      "external_controller": "{{ default(global.clash.external_controller, "127.0.0.1:9090") }}",
      "external_ui": "dashboard"
    }
  }
}
{% endif %}

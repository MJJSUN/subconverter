#include <algorithm>
#include <climits>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <numeric>

#include "config/regmatch.h"
#include "generator/config/subexport.h"
#include "generator/template/templates.h"
#include "handler/settings.h"
#include "parser/config/proxy.h"
#include "script/script_quickjs.h"
#include "utils/bitwise.h"
#include "utils/file_extra.h"
#include "utils/ini_reader/ini_reader.h"
#include "utils/logger.h"
#include "utils/network.h"
#include "utils/rapidjson_extra.h"
#include "utils/regexp.h"
#include "utils/stl_extra.h"
#include "utils/urlencode.h"
#include "utils/yamlcpp_extra.h"
#include "nodemanip.h"
#include "ruleconvert.h"

extern string_array ss_ciphers, ssr_ciphers;

const string_array clashr_protocols = {
    "origin", "auth_sha1_v4", "auth_aes128_md5", "auth_aes128_sha1", "auth_chain_a",
    "auth_chain_b"};
const string_array clashr_obfs = {
    "plain", "http_simple", "http_post", "random_head", "tls1.2_ticket_auth",
    "tls1.2_ticket_fastauth"};
const string_array clash_ssr_ciphers = {
    "rc4-md5", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb",
    "aes-192-cfb", "aes-256-cfb", "chacha20-ietf", "xchacha20", "none"};
bool isNumeric(const std::string &str)
{
  for (char c : str)
  {
    if (!std::isdigit(static_cast<unsigned char>(c)))
    {
      return false;
    }
  }
  return true;
}

std::string
vmessLinkConstruct(const std::string &remarks, const std::string &add, const std::string &port, const std::string &type,
                   const std::string &id, const std::string &aid, const std::string &net, const std::string &path,
                   const std::string &host, const std::string &tls)
{
  rapidjson::StringBuffer sb;
  rapidjson::Writer<rapidjson::StringBuffer> writer(sb);
  writer.StartObject();
  writer.Key("v");
  writer.String("2");
  writer.Key("ps");
  writer.String(remarks.data());
  writer.Key("add");
  writer.String(add.data());
  writer.Key("port");
  writer.String(port.data());
  writer.Key("type");
  writer.String(type.empty() ? "none" : type.data());
  writer.Key("id");
  writer.String(id.data());
  writer.Key("aid");
  writer.String(aid.data());
  writer.Key("net");
  writer.String(net.empty() ? "tcp" : net.data());
  writer.Key("path");
  writer.String(path.data());
  writer.Key("host");
  writer.String(host.data());
  writer.Key("tls");
  writer.String(tls.data());
  writer.EndObject();
  return sb.GetString();
}

bool matchRange(const std::string &range, int target)
{
  string_array vArray = split(range, ",");
  bool match = false;
  std::string range_begin_str, range_end_str;
  int range_begin, range_end;
  static const std::string reg_num = "-?\\d+", reg_range = "(\\d+)-(\\d+)", reg_not = "\\!-?(\\d+)", reg_not_range = "\\!(\\d+)-(\\d+)", reg_less = "(\\d+)-", reg_more = "(\\d+)\\+";
  for (std::string &x : vArray)
  {
    if (regMatch(x, reg_num))
    {
      if (to_int(x, INT_MAX) == target)
        match = true;
    }
    else if (regMatch(x, reg_range))
    {
      regGetMatch(x, reg_range, 3, 0, &range_begin_str, &range_end_str);
      range_begin = to_int(range_begin_str, INT_MAX);
      range_end = to_int(range_end_str, INT_MIN);
      if (target >= range_begin && target <= range_end)
        match = true;
    }
    else if (regMatch(x, reg_not))
    {
      match = true;
      if (to_int(regReplace(x, reg_not, "$1"), INT_MAX) == target)
        match = false;
    }
    else if (regMatch(x, reg_not_range))
    {
      match = true;
      regGetMatch(x, reg_range, 3, 0, &range_begin_str, &range_end_str);
      range_begin = to_int(range_begin_str, INT_MAX);
      range_end = to_int(range_end_str, INT_MIN);
      if (target >= range_begin && target <= range_end)
        match = false;
    }
    else if (regMatch(x, reg_less))
    {
      if (to_int(regReplace(x, reg_less, "$1"), INT_MAX) >= target)
        match = true;
    }
    else if (regMatch(x, reg_more))
    {
      if (to_int(regReplace(x, reg_more, "$1"), INT_MIN) <= target)
        match = true;
    }
  }
  return match;
}

bool applyMatcher(const std::string &rule, std::string &real_rule, const Proxy &node)
{
  std::string target, ret_real_rule;
  static const std::string groupid_regex = R"(^!!(?:GROUPID|INSERT)=([\d\-+!,]+)(?:!!(.*))?$)", group_regex =
                                                                                                    R"(^!!(?:GROUP)=(.+?)(?:!!(.*))?$)";
  static const std::string type_regex = R"(^!!(?:TYPE)=(.+?)(?:!!(.*))?$)", port_regex = R"(^!!(?:PORT)=(.+?)(?:!!(.*))?$)", server_regex = R"(^!!(?:SERVER)=(.+?)(?:!!(.*))?$)";
  static const std::string transport_regex = R"(^!!(?:TRANSPORT)=(.+?)(?:!!(.*))?$)";
  static const std::map<ProxyType, const char *> types = {
      {ProxyType::Shadowsocks, "SS"},
      {ProxyType::ShadowsocksR, "SSR"},
      {ProxyType::VMess, "VMESS"},
      {ProxyType::Trojan, "TROJAN"},
      {ProxyType::Snell, "SNELL"},
      {ProxyType::HTTP, "HTTP"},
      {ProxyType::HTTPS, "HTTPS"},
      {ProxyType::SOCKS5, "SOCKS5"},
      {ProxyType::WireGuard, "WIREGUARD"},
      {ProxyType::VLESS, "VLESS"},
      {ProxyType::Hysteria, "HYSTERIA"},
      {ProxyType::Hysteria2, "HYSTERIA2"}};
  if (startsWith(rule, "!!GROUP="))
  {
    regGetMatch(rule, group_regex, 3, 0, &target, &ret_real_rule);
    real_rule = ret_real_rule;
    return regFind(node.Group, target);
  }
  else if (startsWith(rule, "!!GROUPID=") || startsWith(rule, "!!INSERT="))
  {
    int dir = startsWith(rule, "!!INSERT=") ? -1 : 1;
    regGetMatch(rule, groupid_regex, 3, 0, &target, &ret_real_rule);
    real_rule = ret_real_rule;
    return matchRange(target, dir * node.GroupId);
  }
  else if (startsWith(rule, "!!TYPE="))
  {
    regGetMatch(rule, type_regex, 3, 0, &target, &ret_real_rule);
    real_rule = ret_real_rule;
    if (node.Type == ProxyType::Unknown)
      return false;
    return regMatch(types.at(node.Type), target);
  }
  else if (startsWith(rule, "!!PORT="))
  {
    regGetMatch(rule, port_regex, 3, 0, &target, &ret_real_rule);
    real_rule = ret_real_rule;
    return matchRange(target, node.Port);
  }
  else if (startsWith(rule, "!!SERVER="))
  {
    regGetMatch(rule, server_regex, 3, 0, &target, &ret_real_rule);
    real_rule = ret_real_rule;
    return regFind(node.Hostname, target);
  }
  else if (startsWith(rule, "!!TRANSPORT="))
  {
    regGetMatch(rule, transport_regex, 3, 0, &target, &ret_real_rule);
    real_rule = ret_real_rule;
    if (node.TransferProtocol.empty())
      return false;
    return regMatch(node.TransferProtocol, target);
  }
  else
    real_rule = rule;
  return true;
}

void processRemark(std::string &remark, const string_array &remarks_list, bool proc_comma = true)
{
  // Replace every '=' with '-' in the remark string to avoid parse errors from the clients.
  //     Surge is tested to yield an error when handling '=' in the remark string,
  //     not sure if other clients have the same problem.
  std::replace(remark.begin(), remark.end(), '=', '-');

  if (proc_comma)
  {
    if (remark.find(',') != std::string::npos)
    {
      remark.insert(0, "\"");
      remark.append("\"");
    }
  }
  std::string tempRemark = remark;
  int cnt = 2;
  while (std::find(remarks_list.cbegin(), remarks_list.cend(), tempRemark) != remarks_list.cend())
  {
    tempRemark = remark + " " + std::to_string(cnt);
    cnt++;
  }
  remark = tempRemark;
}

void groupGenerate(const std::string &rule, std::vector<Proxy> &nodelist, string_array &filtered_nodelist, bool add_direct,
                   extra_settings &ext)
{
  std::string real_rule;
  if (startsWith(rule, "[]") && add_direct)
  {
    filtered_nodelist.emplace_back(rule.substr(2));
  }
#ifndef NO_JS_RUNTIME
  else if (startsWith(rule, "script:") && ext.authorized)
  {
    script_safe_runner(ext.js_runtime, ext.js_context, [&](qjs::Context &ctx)
                       {
            std::string script = fileGet(rule.substr(7), true);
            try {
                ctx.eval(script);
                auto filter = (std::function<std::string(const std::vector<Proxy> &)>) ctx.eval("filter");
                std::string result_list = filter(nodelist);
                filtered_nodelist = split(regTrim(result_list), "\n");
            } catch (qjs::exception) {
                script_print_stack(ctx);
            } }, global.scriptCleanContext);
  }
#endif // NO_JS_RUNTIME
  else
  {
    for (Proxy &x : nodelist)
    {
      if (applyMatcher(rule, real_rule, x) && (real_rule.empty() || regFind(x.Remark, real_rule)) &&
          std::find(filtered_nodelist.begin(), filtered_nodelist.end(), x.Remark) == filtered_nodelist.end())
        filtered_nodelist.emplace_back(x.Remark);
    }
  }
}

void xhttpReuseToClash(YAML::Node node, const XhttpReuseSettings &settings)
{
  if (settings.empty())
    return;

  if (!settings.MaxConnections.empty())
    node["max-connections"] = settings.MaxConnections;
  if (!settings.MaxConcurrency.empty())
    node["max-concurrency"] = settings.MaxConcurrency;
  if (!settings.CMaxReuseTimes.empty())
    node["c-max-reuse-times"] = settings.CMaxReuseTimes;
  if (!settings.HMaxRequestTimes.empty())
    node["h-max-request-times"] = settings.HMaxRequestTimes;
  if (!settings.HMaxReusableSecs.empty())
    node["h-max-reusable-secs"] = settings.HMaxReusableSecs;
}

void xhttpDownloadToClash(YAML::Node node, const XhttpDownloadSettings &settings)
{
  if (settings.empty())
    return;

  if (!settings.Path.empty())
    node["path"] = settings.Path;
  if (!settings.Host.empty())
    node["host"] = settings.Host;
  if (!settings.XPaddingBytes.empty())
    node["x-padding-bytes"] = settings.XPaddingBytes;
  if (!settings.XPaddingObfsMode.is_undef())
    node["x-padding-obfs-mode"] = settings.XPaddingObfsMode.get();
  if (!settings.XPaddingKey.empty())
    node["x-padding-key"] = settings.XPaddingKey;
  if (!settings.XPaddingHeader.empty())
    node["x-padding-header"] = settings.XPaddingHeader;
  if (!settings.XPaddingPlacement.empty())
    node["x-padding-placement"] = settings.XPaddingPlacement;
  if (!settings.XPaddingMethod.empty())
    node["x-padding-method"] = settings.XPaddingMethod;
  if (!settings.ScMaxEachPostBytes.empty())
    node["sc-max-each-post-bytes"] = settings.ScMaxEachPostBytes;
  if (!settings.Server.empty())
    node["server"] = settings.Server;
  if (settings.Port != 0)
    node["port"] = settings.Port;
  if (!settings.TLS.is_undef())
    node["tls"] = settings.TLS.get();
  if (!settings.ServerName.empty())
    node["servername"] = settings.ServerName;
  if (!settings.Fingerprint.empty())
    node["client-fingerprint"] = settings.Fingerprint;
  if (!settings.AlpnList.empty())
  {
    for (const auto &item : settings.AlpnList)
      node["alpn"].push_back(item);
  }
  xhttpReuseToClash(node["reuse-settings"], settings.ReuseSettings);
}

void xhttpConfigToClash(YAML::Node node, const Proxy &proxy)
{
  node["path"] = proxy.Path;
  if (!proxy.Host.empty())
    node["host"] = proxy.Host;
  if (!proxy.XhttpMode.empty())
    node["mode"] = proxy.XhttpMode;
  if (!proxy.Xhttp.XPaddingBytes.empty())
    node["x-padding-bytes"] = proxy.Xhttp.XPaddingBytes;
  if (!proxy.Xhttp.XPaddingObfsMode.is_undef())
    node["x-padding-obfs-mode"] = proxy.Xhttp.XPaddingObfsMode.get();
  if (!proxy.Xhttp.XPaddingKey.empty())
    node["x-padding-key"] = proxy.Xhttp.XPaddingKey;
  if (!proxy.Xhttp.XPaddingHeader.empty())
    node["x-padding-header"] = proxy.Xhttp.XPaddingHeader;
  if (!proxy.Xhttp.XPaddingPlacement.empty())
    node["x-padding-placement"] = proxy.Xhttp.XPaddingPlacement;
  if (!proxy.Xhttp.XPaddingMethod.empty())
    node["x-padding-method"] = proxy.Xhttp.XPaddingMethod;
  if (!proxy.Xhttp.ScMaxEachPostBytes.empty())
    node["sc-max-each-post-bytes"] = proxy.Xhttp.ScMaxEachPostBytes;
  if (!proxy.Xhttp.NoGrpcHeader.is_undef())
    node["no-grpc-header"] = proxy.Xhttp.NoGrpcHeader.get();
  if (!proxy.Xhttp.Headers.empty())
  {
    for (const auto &[key, value] : proxy.Xhttp.Headers)
      node["headers"][key] = value;
  }
  xhttpReuseToClash(node["reuse-settings"], proxy.Xhttp.ReuseSettings);
  xhttpDownloadToClash(node["download-settings"], proxy.Xhttp.DownloadSettings);
}

bool addStringOrNumberJsonMember(rapidjson::Value &node, const char *name, const std::string &value,
                                 rapidjson::MemoryPoolAllocator<> &allocator)
{
  if (value.empty())
    return false;

  bool numeric = !value.empty();
  std::size_t start = value[0] == '-' ? 1 : 0;
  if (start >= value.size())
    numeric = false;
  for (std::size_t i = start; numeric && i < value.size(); i++)
  {
    if (!std::isdigit(static_cast<unsigned char>(value[i])))
      numeric = false;
  }

  if (numeric)
  {
    try
    {
      rapidjson::Value number;
      number.SetInt64(static_cast<int64_t>(std::stoll(value)));
      node.AddMember(rapidjson::Value(name, allocator), number, allocator);
      return true;
    }
    catch (...)
    {
    }
  }

  node.AddMember(rapidjson::Value(name, allocator), rapidjson::Value(value.c_str(), allocator), allocator);
  return true;
}

void xhttpReuseToJson(rapidjson::Value &node, const XhttpReuseSettings &settings,
                      rapidjson::MemoryPoolAllocator<> &allocator)
{
  if (settings.empty())
    return;

  addStringOrNumberJsonMember(node, "maxConnections", settings.MaxConnections, allocator);
  addStringOrNumberJsonMember(node, "maxConcurrency", settings.MaxConcurrency, allocator);
  addStringOrNumberJsonMember(node, "cMaxReuseTimes", settings.CMaxReuseTimes, allocator);
  addStringOrNumberJsonMember(node, "hMaxRequestTimes", settings.HMaxRequestTimes, allocator);
  addStringOrNumberJsonMember(node, "hMaxReusableSecs", settings.HMaxReusableSecs, allocator);
}

rapidjson::Value xhttpDownloadToJson(const XhttpDownloadSettings &settings, rapidjson::MemoryPoolAllocator<> &allocator)
{
  rapidjson::Value node(rapidjson::kObjectType);
  if (settings.empty())
    return node;

  if (!settings.Server.empty())
    node.AddMember("address", rapidjson::Value(settings.Server.c_str(), allocator), allocator);
  if (settings.Port != 0)
    node.AddMember("port", settings.Port, allocator);
  if (!settings.TLS.is_undef())
    node.AddMember("security", rapidjson::Value(settings.TLS.get() ? "tls" : "none", allocator), allocator);

  if (!settings.ServerName.empty() || !settings.Fingerprint.empty() || !settings.AlpnList.empty())
  {
    rapidjson::Value tlsSettings(rapidjson::kObjectType);
    if (!settings.ServerName.empty())
      tlsSettings.AddMember("serverName", rapidjson::Value(settings.ServerName.c_str(), allocator), allocator);
    if (!settings.Fingerprint.empty())
      tlsSettings.AddMember("fingerprint", rapidjson::Value(settings.Fingerprint.c_str(), allocator), allocator);
    if (!settings.AlpnList.empty())
    {
      rapidjson::Value alpn(rapidjson::kArrayType);
      for (const auto &item : settings.AlpnList)
        alpn.PushBack(rapidjson::Value(item.c_str(), allocator), allocator);
      tlsSettings.AddMember("alpn", alpn, allocator);
    }
    node.AddMember("tlsSettings", tlsSettings, allocator);
  }

  rapidjson::Value xhttpSettings(rapidjson::kObjectType);
  if (!settings.Path.empty())
    xhttpSettings.AddMember("path", rapidjson::Value(settings.Path.c_str(), allocator), allocator);
  if (!settings.Host.empty())
    xhttpSettings.AddMember("host", rapidjson::Value(settings.Host.c_str(), allocator), allocator);
  rapidjson::Value xhttpExtra(rapidjson::kObjectType);
  addStringOrNumberJsonMember(xhttpExtra, "xPaddingBytes", settings.XPaddingBytes, allocator);
  if (!settings.XPaddingObfsMode.is_undef())
    xhttpExtra.AddMember("xPaddingObfsMode", settings.XPaddingObfsMode.get(), allocator);
  if (!settings.XPaddingKey.empty())
    xhttpExtra.AddMember("xPaddingKey", rapidjson::Value(settings.XPaddingKey.c_str(), allocator), allocator);
  if (!settings.XPaddingHeader.empty())
    xhttpExtra.AddMember("xPaddingHeader", rapidjson::Value(settings.XPaddingHeader.c_str(), allocator), allocator);
  if (!settings.XPaddingPlacement.empty())
    xhttpExtra.AddMember("xPaddingPlacement", rapidjson::Value(settings.XPaddingPlacement.c_str(), allocator), allocator);
  if (!settings.XPaddingMethod.empty())
    xhttpExtra.AddMember("xPaddingMethod", rapidjson::Value(settings.XPaddingMethod.c_str(), allocator), allocator);
  addStringOrNumberJsonMember(xhttpExtra, "scMaxEachPostBytes", settings.ScMaxEachPostBytes, allocator);
  if (!settings.ReuseSettings.empty())
  {
    rapidjson::Value xmux(rapidjson::kObjectType);
    xhttpReuseToJson(xmux, settings.ReuseSettings, allocator);
    if (!xmux.ObjectEmpty())
      xhttpExtra.AddMember("xmux", xmux, allocator);
  }
  if (!xhttpExtra.ObjectEmpty())
    xhttpSettings.AddMember("extra", xhttpExtra, allocator);
  if (!xhttpSettings.ObjectEmpty())
    node.AddMember("xhttpSettings", xhttpSettings, allocator);

  node.AddMember("network", "xhttp", allocator);
  return node;
}

std::string buildVlessXhttpExtra(const Proxy &proxy)
{
  rapidjson::Document document;
  document.SetObject();
  auto &allocator = document.GetAllocator();

  if (!proxy.Xhttp.Headers.empty())
  {
    rapidjson::Value headers(rapidjson::kObjectType);
    for (const auto &[key, value] : proxy.Xhttp.Headers)
      headers.AddMember(rapidjson::Value(key.c_str(), allocator), rapidjson::Value(value.c_str(), allocator), allocator);
    document.AddMember("headers", headers, allocator);
  }
  addStringOrNumberJsonMember(document, "xPaddingBytes", proxy.Xhttp.XPaddingBytes, allocator);
  if (!proxy.Xhttp.XPaddingObfsMode.is_undef())
    document.AddMember("xPaddingObfsMode", proxy.Xhttp.XPaddingObfsMode.get(), allocator);
  if (!proxy.Xhttp.XPaddingKey.empty())
    document.AddMember("xPaddingKey", rapidjson::Value(proxy.Xhttp.XPaddingKey.c_str(), allocator), allocator);
  if (!proxy.Xhttp.XPaddingHeader.empty())
    document.AddMember("xPaddingHeader", rapidjson::Value(proxy.Xhttp.XPaddingHeader.c_str(), allocator), allocator);
  if (!proxy.Xhttp.XPaddingPlacement.empty())
    document.AddMember("xPaddingPlacement", rapidjson::Value(proxy.Xhttp.XPaddingPlacement.c_str(), allocator), allocator);
  if (!proxy.Xhttp.XPaddingMethod.empty())
    document.AddMember("xPaddingMethod", rapidjson::Value(proxy.Xhttp.XPaddingMethod.c_str(), allocator), allocator);
  addStringOrNumberJsonMember(document, "scMaxEachPostBytes", proxy.Xhttp.ScMaxEachPostBytes, allocator);
  if (!proxy.Xhttp.NoGrpcHeader.is_undef())
    document.AddMember("noGRPCHeader", proxy.Xhttp.NoGrpcHeader.get(), allocator);
  if (!proxy.Xhttp.ReuseSettings.empty())
  {
    rapidjson::Value xmux(rapidjson::kObjectType);
    xhttpReuseToJson(xmux, proxy.Xhttp.ReuseSettings, allocator);
    if (!xmux.ObjectEmpty())
      document.AddMember("xmux", xmux, allocator);
  }
  if (!proxy.Xhttp.DownloadSettings.empty())
  {
    rapidjson::Value downloadSettings = xhttpDownloadToJson(proxy.Xhttp.DownloadSettings, allocator);
    if (!downloadSettings.ObjectEmpty())
      document.AddMember("downloadSettings", downloadSettings, allocator);
  }

  if (document.ObjectEmpty())
    return "";

  return urlEncode(document | rapidjson_ext::SerializeObject());
}

void proxyToClash(std::vector<Proxy> &nodes, YAML::Node &yamlnode, const ProxyGroupConfigs &extra_proxy_group, bool clashR,
                  extra_settings &ext)
{
  YAML::Node proxies, original_groups;
  std::vector<Proxy> nodelist;
  string_array remarks_list;
  /// proxies style

  bool proxy_block = false, proxy_compact = false, group_block = false, group_compact = false;
  switch (hash_(ext.clash_proxies_style))
  {
  case "block"_hash:
    proxy_block = true;
    break;
  default:
  case "flow"_hash:
    break;
  case "compact"_hash:
    proxy_compact = true;
    break;
  }
  switch (hash_(ext.clash_proxy_groups_style))
  {
  case "block"_hash:
    group_block = true;
    break;
  default:
  case "flow"_hash:
    break;
  case "compact"_hash:
    group_compact = true;
    break;
  }

  for (Proxy &x : nodes)
  {
    YAML::Node singleproxy;

    std::string type = getProxyTypeName(x.Type);
    std::string pluginopts = replaceAllDistinct(x.PluginOption, ";", "&");
    if (ext.append_proxy_type)
      x.Remark = "[" + type + "] " + x.Remark;

    processRemark(x.Remark, remarks_list, false);

    tribool udp = ext.udp;
    tribool xudp = ext.xudp;
    tribool scv = ext.skip_cert_verify;
    tribool tfo = ext.tfo;
    udp.define(x.UDP);
    xudp.define(x.XUDP);
    scv.define(x.AllowInsecure);
    tfo.define(x.TCPFastOpen);
    singleproxy["name"] = x.Remark;
    singleproxy["server"] = x.Hostname;
    
    // For Hysteria and Hysteria2, only set port if no port range is specified
    if ((x.Type == ProxyType::Hysteria || x.Type == ProxyType::Hysteria2) && !x.Ports.empty()) {
      // Don't set port field when ports range is available
    } else {
      singleproxy["port"] = x.Port;
    }

    switch (x.Type)
    {
    case ProxyType::Shadowsocks:
      // latest clash core removed support for chacha20 encryption
      if (ext.filter_deprecated && x.EncryptMethod == "chacha20")
        continue;
      singleproxy["type"] = "ss";
      singleproxy["cipher"] = x.EncryptMethod;
      singleproxy["password"] = x.Password;
      if (std::all_of(x.Password.begin(), x.Password.end(), ::isdigit) && !x.Password.empty())
        singleproxy["password"].SetTag("str");
      switch (hash_(x.Plugin))
      {
      case "simple-obfs"_hash:
      case "obfs-local"_hash:
        singleproxy["plugin"] = "obfs";
        singleproxy["plugin-opts"]["mode"] = urlDecode(getUrlArg(pluginopts, "obfs"));
        singleproxy["plugin-opts"]["host"] = urlDecode(getUrlArg(pluginopts, "obfs-host"));
        break;
      case "v2ray-plugin"_hash:
        singleproxy["plugin"] = "v2ray-plugin";
        singleproxy["plugin-opts"]["mode"] = getUrlArg(pluginopts, "mode");
        singleproxy["plugin-opts"]["host"] = getUrlArg(pluginopts, "host");
        singleproxy["plugin-opts"]["path"] = getUrlArg(pluginopts, "path");
        singleproxy["plugin-opts"]["tls"] = pluginopts.find("tls") != std::string::npos;
        singleproxy["plugin-opts"]["mux"] = pluginopts.find("mux") != std::string::npos;
        if (!scv.is_undef())
          singleproxy["plugin-opts"]["skip-cert-verify"] = scv.get();
        break;
      }
      break;
    case ProxyType::VMess:
      singleproxy["type"] = "vmess";
      singleproxy["uuid"] = x.UserId;
      singleproxy["alterId"] = x.AlterId;
      singleproxy["cipher"] = x.EncryptMethod;
      singleproxy["tls"] = x.TLSSecure;
      if (!x.AlpnList.empty())
      {
        for (auto &item : x.AlpnList)
        {
          singleproxy["alpn"].push_back(item);
        }
      }
      else if (!x.Alpn.empty())
        singleproxy["alpn"].push_back(x.Alpn);
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      if (!x.ServerName.empty())
        singleproxy["servername"] = x.ServerName;
      switch (hash_(x.TransferProtocol))
      {
      case "tcp"_hash:
        break;
      case "ws"_hash:
        singleproxy["network"] = x.TransferProtocol;
        if (ext.clash_new_field_name)
        {
          singleproxy["ws-opts"]["path"] = x.Path;
          if (!x.Host.empty())
            singleproxy["ws-opts"]["headers"]["Host"] = x.Host;
          if (!x.Edge.empty())
            singleproxy["ws-opts"]["headers"]["Edge"] = x.Edge;
        }
        else
        {
          singleproxy["ws-path"] = x.Path;
          if (!x.Host.empty())
            singleproxy["ws-headers"]["Host"] = x.Host;
          if (!x.Edge.empty())
            singleproxy["ws-headers"]["Edge"] = x.Edge;
        }
        break;
      case "http"_hash:
        singleproxy["network"] = x.TransferProtocol;
        singleproxy["http-opts"]["method"] = "GET";
        singleproxy["http-opts"]["path"].push_back(x.Path);
        if (!x.Host.empty())
          singleproxy["http-opts"]["headers"]["Host"].push_back(x.Host);
        if (!x.Edge.empty())
          singleproxy["http-opts"]["headers"]["Edge"].push_back(x.Edge);
        break;
      case "h2"_hash:
        singleproxy["network"] = x.TransferProtocol;
        singleproxy["h2-opts"]["path"] = x.Path;
        if (!x.Host.empty())
          singleproxy["h2-opts"]["host"].push_back(x.Host);
        break;
      case "grpc"_hash:
        singleproxy["network"] = x.TransferProtocol;
        singleproxy["servername"] = x.Host;
        singleproxy["grpc-opts"]["grpc-service-name"] = x.Path;
        singleproxy["grpc-opts"]["grpc-mode"] = (x.GRPCMode.empty() || x.GRPCMode == "gun") ? "multi" : x.GRPCMode;
        break;
      default:
        continue;
      }
      break;
    case ProxyType::ShadowsocksR:
      // ignoring all nodes with unsupported obfs, protocols and encryption
      if (ext.filter_deprecated)
      {
        if (!clashR &&
            std::find(clash_ssr_ciphers.cbegin(), clash_ssr_ciphers.cend(), x.EncryptMethod) ==
                clash_ssr_ciphers.cend())
          continue;
        if (std::find(clashr_protocols.cbegin(), clashr_protocols.cend(), x.Protocol) ==
            clashr_protocols.cend())
          continue;
        if (std::find(clashr_obfs.cbegin(), clashr_obfs.cend(), x.OBFS) == clashr_obfs.cend())
          continue;
      }

      singleproxy["type"] = "ssr";
      singleproxy["cipher"] = x.EncryptMethod == "none" ? "dummy" : x.EncryptMethod;
      singleproxy["password"] = x.Password;
      if (std::all_of(x.Password.begin(), x.Password.end(), ::isdigit) && !x.Password.empty())
        singleproxy["password"].SetTag("str");
      singleproxy["protocol"] = x.Protocol;
      singleproxy["obfs"] = x.OBFS;
      if (clashR)
      {
        singleproxy["protocolparam"] = x.ProtocolParam;
        singleproxy["obfsparam"] = x.OBFSParam;
      }
      else
      {
        singleproxy["protocol-param"] = x.ProtocolParam;
        singleproxy["obfs-param"] = x.OBFSParam;
      }
      break;
    case ProxyType::SOCKS5:
      singleproxy["type"] = "socks5";
      if (!x.Username.empty())
        singleproxy["username"] = x.Username;
      if (!x.Password.empty())
      {
        singleproxy["password"] = x.Password;
        if (std::all_of(x.Password.begin(), x.Password.end(), ::isdigit))
          singleproxy["password"].SetTag("str");
      }
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      break;
    case ProxyType::HTTP:
    case ProxyType::HTTPS:
      singleproxy["type"] = "http";
      if (!x.Username.empty())
        singleproxy["username"] = x.Username;
      if (!x.Password.empty())
      {
        singleproxy["password"] = x.Password;
        if (std::all_of(x.Password.begin(), x.Password.end(), ::isdigit))
          singleproxy["password"].SetTag("str");
      }
      singleproxy["tls"] = x.TLSSecure;
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      break;
    case ProxyType::Trojan:
      singleproxy["type"] = "trojan";
      singleproxy["password"] = x.Password;
      if (!x.ServerName.empty())
        singleproxy["sni"] = x.ServerName;
      else if (!x.Host.empty())
      {
        singleproxy["sni"] = x.Host;
      }
      if (!x.AlpnList.empty())
      {
        for (auto &item : x.AlpnList)
        {
          singleproxy["alpn"].push_back(item);
        }
      }
      else if (!x.Alpn.empty())
        singleproxy["alpn"].push_back(x.Alpn);
      if (std::all_of(x.Password.begin(), x.Password.end(), ::isdigit) && !x.Password.empty())
      {
        singleproxy["password"].SetTag("str");
      }
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      switch (hash_(x.TransferProtocol))
      {
      case "tcp"_hash:
        break;
      case "grpc"_hash:
        singleproxy["network"] = x.TransferProtocol;
        if (!x.Path.empty())
          singleproxy["grpc-opts"]["grpc-service-name"] = x.Path;
        singleproxy["grpc-opts"]["grpc-mode"] = (x.GRPCMode.empty() || x.GRPCMode == "gun") ? "multi" : x.GRPCMode;
        break;
      case "ws"_hash:
        singleproxy["network"] = x.TransferProtocol;
        singleproxy["ws-opts"]["path"] = x.Path;
        if (!x.Host.empty())
          singleproxy["ws-opts"]["headers"]["Host"] = x.Host;
        break;
      }
      break;
    case ProxyType::Snell:
      if (x.SnellVersion >= 4)
        continue;
      singleproxy["type"] = "snell";
      singleproxy["psk"] = x.Password;
      if (x.SnellVersion != 0)
        singleproxy["version"] = x.SnellVersion;
      if (!x.OBFS.empty())
      {
        singleproxy["obfs-opts"]["mode"] = x.OBFS;
        if (!x.Host.empty())
          singleproxy["obfs-opts"]["host"] = x.Host;
      }
      if (std::all_of(x.Password.begin(), x.Password.end(), ::isdigit) && !x.Password.empty())
        singleproxy["password"].SetTag("str");
      break;
    case ProxyType::WireGuard:
      singleproxy["type"] = "wireguard";
      singleproxy["public-key"] = x.PublicKey;
      singleproxy["private-key"] = x.PrivateKey;
      singleproxy["ip"] = x.SelfIP;
      if (!x.SelfIPv6.empty())
        singleproxy["ipv6"] = x.SelfIPv6;
      if (!x.PreSharedKey.empty())
        singleproxy["preshared-key"] = x.PreSharedKey;
      if (!x.DnsServers.empty())
        singleproxy["dns"] = x.DnsServers;
      if (x.Mtu > 0)
        singleproxy["mtu"] = x.Mtu;
      break;
    case ProxyType::Hysteria:
      singleproxy["type"] = "hysteria";
      singleproxy["auth_str"] = x.Auth;
      singleproxy["auth-str"] = x.Auth;
      singleproxy["up"] = x.UpMbps;
      singleproxy["down"] = x.DownMbps;
      if (!x.Ports.empty())
      {
        singleproxy["ports"] = x.Ports;
      }
      if (!tfo.is_undef())
      {
        singleproxy["fast-open"] = tfo.get();
      }
      if (!x.FakeType.empty())
        singleproxy["protocol"] = x.FakeType;
      if (!x.ServerName.empty())
        singleproxy["sni"] = x.ServerName;
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      if (x.Insecure == "1")
        singleproxy["skip-cert-verify"] = true;
      if (!x.Alpn.empty())
        singleproxy["alpn"].push_back(x.Alpn);
      if (!x.OBFSParam.empty())
        singleproxy["obfs"] = x.OBFSParam;
      break;
    case ProxyType::Hysteria2:
      singleproxy["type"] = "hysteria2";
      singleproxy["password"] = x.Password;
      singleproxy["auth"] = x.Password;
      if (!x.PublicKey.empty())
      {
        singleproxy["ca-str"] = x.PublicKey;
      }
      if (!x.ServerName.empty())
      {
        singleproxy["sni"] = x.ServerName;
      }
      if (!x.UpMbps.empty())
        singleproxy["up"] = x.UpMbps;
      if (!x.DownMbps.empty())
        singleproxy["down"] = x.DownMbps;
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      if (!x.Alpn.empty())
        singleproxy["alpn"].push_back(x.Alpn);
      if (!x.OBFSParam.empty())
        singleproxy["obfs"] = x.OBFSParam;
      if (!x.OBFSPassword.empty())
        singleproxy["obfs-password"] = x.OBFSPassword;
      if (!x.Ports.empty())
        singleproxy["ports"] = x.Ports;
      break;
    case ProxyType::TUIC:
      singleproxy["type"] = "tuic";
      if (!x.Password.empty())
      {
        singleproxy["password"] = x.Password;
      }
      if (!x.UserId.empty())
      {
        singleproxy["uuid"] = x.UserId;
      }
      if (!x.token.empty())
      {
        singleproxy["token"] = x.token;
      }
      if (!x.ServerName.empty())
      {
        singleproxy["sni"] = x.ServerName;
      }
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      if (!x.Alpn.empty())
        singleproxy["alpn"].push_back(x.Alpn);
      singleproxy["disable-sni"] = x.DisableSni.get();
      singleproxy["reduce-rtt"] = x.ReduceRtt.get();
      singleproxy["request-timeout"] = x.RequestTimeout;
      if (!x.UdpRelayMode.empty())
      {
        if (x.UdpRelayMode == "native" || x.UdpRelayMode == "quic")
        {
          singleproxy["udp-relay-mode"] = x.UdpRelayMode;
        }
      }
      if (!x.CongestionControl.empty())
      {
        singleproxy["congestion-controller"] = x.CongestionControl;
      }
      break;
    case ProxyType::AnyTLS:
      singleproxy["type"] = "anytls";
      if (!x.Password.empty())
      {
        singleproxy["password"] = x.Password;
      }
      if (!x.Fingerprint.empty())
      {
        singleproxy["client-fingerprint"] = x.Fingerprint;
      }
      if (!udp.is_undef())
      {
        singleproxy["udp"] = udp.get();
      }
      if (!x.ServerName.empty())
      {
        singleproxy["sni"] = x.SNI;
      }
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      if (!x.AlpnList.empty())
      {
        for (auto &item : x.AlpnList)
        {
          singleproxy["alpn"].push_back(item);
        }
      }
      break;
    case ProxyType::Mieru:
      singleproxy["type"] = "mieru";
      if (!x.Password.empty())
      {
        singleproxy["password"] = x.Password;
      }
      if (!x.Username.empty())
      {
        singleproxy["username"] = x.Username;
      }
      if (!x.Multiplexing.empty())
      {
        singleproxy["multiplexing"] = x.Multiplexing;
      }
      if (!x.TransferProtocol.empty())
      {
        singleproxy["transport"] = x.TransferProtocol;
      }
      if (!x.Ports.empty())
      {
        singleproxy["port-range"] = x.Ports;
        singleproxy.remove("port");
      }
      break;
    case ProxyType::VLESS:
    {
      singleproxy["type"] = "vless";
      singleproxy["uuid"] = x.UserId;
      singleproxy["encryption"] = x.EncryptMethod.empty() ? "" : x.EncryptMethod;
      singleproxy["tls"] = x.TLSSecure;
      if (!x.AlpnList.empty())
      {
        for (auto &item : x.AlpnList)
        {
          singleproxy["alpn"].push_back(item);
        }
      }
      if (!tfo.is_undef())
        singleproxy["tfo"] = tfo.get();
      if (xudp && udp)
        singleproxy["xudp"] = true;
      if (!x.PacketEncoding.empty())
      {
        singleproxy["packet-encoding"] = x.PacketEncoding;
      }
      std::string clashEchConfig;
      if (!x.ClashEchConfig.empty())
      {
        clashEchConfig = x.ClashEchConfig;
      }
      else if (x.ClashEchDnsServer.empty())
      {
        clashEchConfig = x.Ech;
      }
      if (!clashEchConfig.empty() || !x.ClashEchDnsServer.empty() || !x.ClashEchQueryServerName.empty())
      {
        singleproxy["ech-opts"]["enable"] = true;
        if (!clashEchConfig.empty())
        {
          singleproxy["ech-opts"]["config"] = clashEchConfig;
        }
        if (!x.ClashEchDnsServer.empty())
        {
          singleproxy["ech-opts"]["dns-server"] = x.ClashEchDnsServer;
        }
        if (!x.ClashEchQueryServerName.empty())
        {
          singleproxy["ech-opts"]["query-server-name"] = x.ClashEchQueryServerName;
        }
      }
      if (!x.Flow.empty())
        singleproxy["flow"] = x.Flow;
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      if (!x.PublicKey.empty())
      {
        singleproxy["reality-opts"]["public-key"] = x.PublicKey;
        if (!x.SupportX25519MLKEM768.is_undef())
          singleproxy["reality-opts"]["support-x25519mlkem768"] = x.SupportX25519MLKEM768.get();
      }
      if (!x.ServerName.empty())
        singleproxy["servername"] = x.ServerName;
      if (!x.ShortId.empty())
      {
        singleproxy["reality-opts"]["short-id"] = "" + x.ShortId;
      }
      if (!x.PublicKey.empty() || x.Flow == "xtls-rprx-vision")
      {
        singleproxy["client-fingerprint"] = "chrome";
      }
      if (!x.Fingerprint.empty())
      {
        singleproxy["client-fingerprint"] = x.Fingerprint;
      }
      switch (hash_(x.TransferProtocol))
      {
      case "tcp"_hash:
        singleproxy["network"] = x.TransferProtocol;
        break;
      case "ws"_hash:
        singleproxy["network"] = x.TransferProtocol;
        if (ext.clash_new_field_name)
        {
          singleproxy["ws-opts"]["path"] = x.Path;
          if (!x.Host.empty())
            singleproxy["ws-opts"]["headers"]["Host"] = x.Host;
          if (!x.Edge.empty())
            singleproxy["ws-opts"]["headers"]["Edge"] = x.Edge;
          if (!x.V2rayHttpUpgrade.is_undef())
          {
            singleproxy["ws-opts"]["v2ray-http-upgrade"] = x.V2rayHttpUpgrade.get();
          }
        }
        else
        {
          singleproxy["ws-path"] = x.Path;
          if (!x.Host.empty())
            singleproxy["ws-headers"]["Host"] = x.Host;
          if (!x.Edge.empty())
            singleproxy["ws-headers"]["Edge"] = x.Edge;
        }
        break;
      case "http"_hash:
        singleproxy["network"] = x.TransferProtocol;
        singleproxy["http-opts"]["method"] = "GET";
        singleproxy["http-opts"]["path"].push_back(x.Path);
        if (!x.Host.empty())
          singleproxy["http-opts"]["headers"]["Host"].push_back(x.Host);
        if (!x.Edge.empty())
          singleproxy["http-opts"]["headers"]["Edge"].push_back(x.Edge);
        break;
      case "h2"_hash:
        singleproxy["network"] = x.TransferProtocol;
        singleproxy["h2-opts"]["path"] = x.Path;
        if (!x.Host.empty())
          singleproxy["h2-opts"]["host"].push_back(x.Host);
        break;
      case "xhttp"_hash:
        singleproxy["network"] = x.TransferProtocol;
        xhttpConfigToClash(singleproxy["xhttp-opts"], x);
        break;
      case "grpc"_hash:
        singleproxy["network"] = x.TransferProtocol;
        singleproxy["grpc-opts"]["grpc-mode"] = (x.GRPCMode.empty() || x.GRPCMode == "gun") ? "multi" : x.GRPCMode;
        singleproxy["grpc-opts"]["grpc-service-name"] = x.GRPCServiceName;
        break;
      default:
        continue;
      }
      break;
    }
    default:
      continue;
    }

    for (const auto &[key, value] : x.Smux)
    {
      const auto dot = key.find('.');
      auto dest = dot == String::npos ? singleproxy["smux"][key]
                                     : singleproxy["smux"][key.substr(0, dot)][key.substr(dot + 1)];
      if (key == "protocol")
        dest = value;
      else if (value == "true" || value == "false")
        dest = (value == "true");
      else
        dest = std::stoi(value);
    }

    // UDP is not supported yet in clash using snell
    // sees in https://dreamacro.github.io/clash/configuration/outbound.html#snell
    if (udp && x.Type != ProxyType::Snell && x.Type != ProxyType::TUIC)
      singleproxy["udp"] = true;
    if (proxy_block)
      singleproxy.SetStyle(YAML::EmitterStyle::Block);
    else
      singleproxy.SetStyle(YAML::EmitterStyle::Flow);
    proxies.push_back(singleproxy);
    remarks_list.emplace_back(x.Remark);
    nodelist.emplace_back(x);
  }

  if (proxy_compact)
    proxies.SetStyle(YAML::EmitterStyle::Flow);

  if (ext.nodelist)
  {
    YAML::Node provider;
    provider["proxies"] = proxies;
    yamlnode.reset(provider);
    return;
  }

  if (ext.clash_new_field_name)
    yamlnode["proxies"] = proxies;
  else
    yamlnode["Proxy"] = proxies;

  for (const ProxyGroupConfig &x : extra_proxy_group)
  {
    YAML::Node singlegroup;
    string_array filtered_nodelist;

    singlegroup["name"] = x.Name;
    if (x.Type == ProxyGroupType::Smart)
      singlegroup["type"] = "url-test";
    else
      singlegroup["type"] = x.TypeStr();

    switch (x.Type)
    {
    case ProxyGroupType::Select:
    case ProxyGroupType::Relay:
      break;
    case ProxyGroupType::LoadBalance:
      singlegroup["strategy"] = x.StrategyStr();
      [[fallthrough]];
    case ProxyGroupType::Smart:
      [[fallthrough]];
    case ProxyGroupType::URLTest:
      if (!x.Lazy.is_undef())
        singlegroup["lazy"] = x.Lazy.get();
      [[fallthrough]];
    case ProxyGroupType::Fallback:
      singlegroup["url"] = x.Url;
      if (x.Interval > 0)
        singlegroup["interval"] = x.Interval;
      if (x.Tolerance > 0)
        singlegroup["tolerance"] = x.Tolerance;
      break;
    default:
      continue;
    }
    if (!x.DisableUdp.is_undef())
      singlegroup["disable-udp"] = x.DisableUdp.get();

    for (const auto &y : x.Proxies)
      groupGenerate(y, nodelist, filtered_nodelist, true, ext);

    if (!x.UsingProvider.empty())
      singlegroup["use"] = x.UsingProvider;
    else
    {
      if (filtered_nodelist.empty())
        filtered_nodelist.emplace_back("DIRECT");
    }
    if (!filtered_nodelist.empty())
      singlegroup["proxies"] = filtered_nodelist;
    if (group_block)
      singlegroup.SetStyle(YAML::EmitterStyle::Block);
    else
      singlegroup.SetStyle(YAML::EmitterStyle::Flow);

    bool replace_flag = false;
    for (auto &&original_group : original_groups)
    {
      if (original_group["name"].as<std::string>() == x.Name)
      {
        original_group.reset(singlegroup);
        replace_flag = true;
        break;
      }
    }
    if (!replace_flag)
      original_groups.push_back(singlegroup);
  }
  if (group_compact)
    original_groups.SetStyle(YAML::EmitterStyle::Flow);

  if (ext.clash_new_field_name)
    yamlnode["proxy-groups"] = original_groups;
  else
    yamlnode["Proxy Group"] = original_groups;
}

static std::string dumpClashYaml(const YAML::Node &node)
{
  // yaml-cpp emits numeric short IDs as plain scalars. Preserve leading zeros
  // in both full configs and proxy lists, without consuming following fields.
  std::string input = YAML::Dump(node);
  const std::string key = "short-id: ";
  size_t pos = 0;
  while ((pos = input.find(key, pos)) != std::string::npos)
  {
    const auto before = input.find_last_not_of(" \t", pos - 1);
    pos += key.size();
    if (before != std::string::npos && std::string(",{\r\n").find(input[before]) == std::string::npos)
      continue;
    auto end = input.find_first_not_of("0123456789abcdefABCDEF", pos);
    if (end == pos || (end != std::string::npos && std::string(",}\r\n").find(input[end]) == std::string::npos))
      continue;
    if (end == std::string::npos)
      end = input.size();
    input.insert(end, 1, '"');
    input.insert(pos, 1, '"');
    pos = end + 2;
  }
  return input;
}

std::string proxyToClash(std::vector<Proxy> &nodes, const std::string &base_conf,
                         std::vector<RulesetContent> &ruleset_content_array,
                         const ProxyGroupConfigs &extra_proxy_group,
                         bool clashR, extra_settings &ext)
{
  YAML::Node yamlnode;

  try
  {
    yamlnode = YAML::Load(base_conf);
  }
  catch (std::exception &e)
  {
    writeLog(0, std::string("Clash base loader failed with error: ") + e.what(), LOG_LEVEL_ERROR);
    return "";
  }

  proxyToClash(nodes, yamlnode, extra_proxy_group, clashR, ext);

  if (ext.nodelist || !ext.enable_rule_generator)
    return dumpClashYaml(yamlnode);

  if (!ext.managed_config_prefix.empty() || ext.clash_script)
  {
    if (yamlnode["mode"].IsDefined())
    {
      if (ext.clash_new_field_name)
        yamlnode["mode"] = ext.clash_script ? "script" : "rule";
      else
        yamlnode["mode"] = ext.clash_script ? "Script" : "Rule";
    }

    renderClashScript(yamlnode, ruleset_content_array, ext.managed_config_prefix, ext.clash_script,
                      ext.overwrite_original_rules, ext.clash_classical_ruleset);
    return dumpClashYaml(yamlnode);
  }

  std::string output_content = rulesetToClashStr(yamlnode, ruleset_content_array, ext.overwrite_original_rules,
                                                 ext.clash_new_field_name);
  std::string yamlnode_str = dumpClashYaml(yamlnode);
  output_content.insert(0, yamlnode_str);
  // rulesetToClash(yamlnode, ruleset_content_array, ext.overwrite_original_rules, ext.clash_new_field_name);
  // std::string output_content = YAML::Dump(yamlnode);
  replaceAll(output_content, "!<str> ", "");
  return output_content;
}

void replaceAll(std::string &input, const std::string &search, const std::string &replace)
{
  size_t pos = 0;
  while ((pos = input.find(search, pos)) != std::string::npos)
  {
    input.replace(pos, search.length(), replace);
    pos += replace.length();
  }
}

// peer = (public-key = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=, allowed-ips = "0.0.0.0/0, ::/0", endpoint = engage.cloudflareclient.com:2408, client-id = 139/184/125),(public-key = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=, endpoint = engage.cloudflareclient.com:2408)
std::string generatePeer(Proxy &node, bool client_id_as_reserved = false)
{
  std::string result;
  result += "public-key = " + node.PublicKey;
  result += ", endpoint = " + node.Hostname + ":" + std::to_string(node.Port);
  if (!node.AllowedIPs.empty())
    result += ", allowed-ips = \"" + node.AllowedIPs + "\"";
  if (!node.ClientId.empty())
  {
    if (client_id_as_reserved)
      result += ", reserved = [" + node.ClientId + "]";
    else
      result += ", client-id = " + node.ClientId;
  }
  return result;
}

std::string proxyToSurge(std::vector<Proxy> &nodes, const std::string &base_conf,
                         std::vector<RulesetContent> &ruleset_content_array,
                         const ProxyGroupConfigs &extra_proxy_group,
                         int surge_ver, extra_settings &ext)
{
  INIReader ini;
  std::string output_nodelist;
  std::vector<Proxy> nodelist;
  unsigned short local_port = 1080;
  string_array remarks_list;

  ini.store_any_line = true;
  // filter out sections that requires direct-save
  ini.add_direct_save_section("General");
  ini.add_direct_save_section("Replica");
  ini.add_direct_save_section("Rule");
  ini.add_direct_save_section("MITM");
  ini.add_direct_save_section("Script");
  ini.add_direct_save_section("Host");
  ini.add_direct_save_section("URL Rewrite");
  ini.add_direct_save_section("Header Rewrite");
  if (ini.parse(base_conf) != 0 && !ext.nodelist)
  {
    writeLog(0, "Surge base loader failed with error: " + ini.get_last_error(), LOG_LEVEL_ERROR);
    return "";
  }

  ini.set_current_section("Proxy");
  ini.erase_section();
  ini.set("{NONAME}", "DIRECT = direct");

  for (Proxy &x : nodes)
  {
    if (ext.append_proxy_type)
    {
      std::string type = getProxyTypeName(x.Type);
      x.Remark = "[" + type + "] " + x.Remark;
    }

    processRemark(x.Remark, remarks_list);

    std::string &hostname = x.Hostname, &sni = x.ServerName, &username = x.Username, &password = x.Password, &method = x.EncryptMethod, &id = x.UserId, &transproto = x.TransferProtocol, &host = x.Host, &edge = x.Edge, &path = x.Path, &protocol = x.Protocol, &protoparam = x.ProtocolParam, &obfs = x.OBFS, &obfsparam = x.OBFSParam, &plugin = x.Plugin, &pluginopts = x.PluginOption, &underlying_proxy = x.UnderlyingProxy;
    std::string port = std::to_string(x.Port);
    ;
    bool &tlssecure = x.TLSSecure;

    tribool udp = ext.udp, tfo = ext.tfo, scv = ext.skip_cert_verify, tls13 = ext.tls13;
    udp.define(x.UDP);
    tfo.define(x.TCPFastOpen);
    scv.define(x.AllowInsecure);
    tls13.define(x.TLS13);

    std::string proxy, section, real_section;
    string_array args, headers;
    std::string search = " Mbps";

    switch (x.Type)
    {
    case ProxyType::Shadowsocks:
      if (surge_ver >= 3 || surge_ver == -3)
      {
        proxy = "ss, " + hostname + ", " + port + ", encrypt-method=" + method + ", password=" +
                password;
      }
      else
      {
        proxy = "custom, " + hostname + ", " + port + ", " + method + ", " + password +
                ", https://github.com/pobizhe/SSEncrypt/raw/master/SSEncrypt.module";
      }
      if (!plugin.empty())
      {
        switch (hash_(plugin))
        {
        case "simple-obfs"_hash:
        case "obfs-local"_hash:
          if (!pluginopts.empty())
            proxy += "," + replaceAllDistinct(pluginopts, ";", ",");
          break;
        default:
          continue;
        }
      }
      break;
    case ProxyType::VMess:
      if (surge_ver < 4 && surge_ver != -3)
        continue;
      proxy = "vmess, " + hostname + ", " + port + ", username=" + id + ", tls=" +
              (tlssecure ? "true" : "false") + ", vmess-aead=" + (x.AlterId == 0 ? "true" : "false");
      if (tlssecure && !tls13.is_undef())
        proxy += ", tls13=" + std::string(tls13 ? "true" : "false");
      switch (hash_(transproto))
      {
      case "tcp"_hash:
        break;
      case "ws"_hash:
        if (host.empty())
          proxy += ", ws=true, ws-path=" + path + ", sni=" + hostname;
        else
          proxy += ", ws=true, ws-path=" + path + ", sni=" + host;
        if (!host.empty())
          headers.push_back("Host:" + host);
        if (!edge.empty())
          headers.push_back("Edge:" + edge);
        if (!headers.empty())
          proxy += ", ws-headers=" + join(headers, "|");
        break;
      default:
        continue;
      }
      if (!scv.is_undef())
        proxy += ", skip-cert-verify=" + scv.get_str();
      break;
    case ProxyType::ShadowsocksR:
      if (ext.surge_ssr_path.empty() || surge_ver < 2)
        continue;
      proxy = "external, exec=\"" + ext.surge_ssr_path + "\", args=\"";
      args = {
          "-l", std::to_string(local_port), "-s", hostname, "-p", port, "-m", method, "-k", password,
          "-o", obfs, "-O", protocol};
      if (!obfsparam.empty())
      {
        args.emplace_back("-g");
        args.emplace_back(std::move(obfsparam));
      }
      if (!protoparam.empty())
      {
        args.emplace_back("-G");
        args.emplace_back(std::move(protoparam));
      }
      proxy += join(args, "\", args=\"");
      proxy += "\", local-port=" + std::to_string(local_port);
      if (isIPv4(hostname) || isIPv6(hostname))
        proxy += ", addresses=" + hostname;
      else if (global.surgeResolveHostname)
        proxy += ", addresses=" + hostnameToIPAddr(hostname);
      local_port++;
      break;
    case ProxyType::SOCKS5:
      proxy = "socks5, " + hostname + ", " + port;
      if (!username.empty())
        proxy += ", username=" + username;
      if (!password.empty())
        proxy += ", password=" + password;
      if (!scv.is_undef())
        proxy += ", skip-cert-verify=" + scv.get_str();
      break;
    case ProxyType::HTTPS:
      if (surge_ver == -3)
      {
        proxy = "https, " + hostname + ", " + port + ", " + username + ", " + password;
        if (!scv.is_undef())
          proxy += ", skip-cert-verify=" + scv.get_str();
        break;
      }
      [[fallthrough]];
    case ProxyType::HTTP:
      proxy = "http, " + hostname + ", " + port;
      if (!username.empty())
        proxy += ", username=" + username;
      if (!password.empty())
        proxy += ", password=" + password;
      proxy += std::string(", tls=") + (x.TLSSecure ? "true" : "false");
      if (!scv.is_undef())
        proxy += ", skip-cert-verify=" + scv.get_str();
      break;
    case ProxyType::Trojan:
      if (surge_ver < 4 && surge_ver != -3)
        continue;
      proxy = "trojan, " + hostname + ", " + port + ", password=" + password;
      if (x.SnellVersion != 0)
        proxy += ", version=" + std::to_string(x.SnellVersion);
      if (!sni.empty())
      {
        proxy += ", sni=" + sni;
      }
      else if (!host.empty())
      {
        proxy += ", sni=" + host;
      }
      if (!scv.is_undef())
        proxy += ", skip-cert-verify=" + scv.get_str();
      break;
    case ProxyType::Snell:
      proxy = "snell, " + hostname + ", " + port + ", psk=" + password;
      if (!obfs.empty())
      {
        proxy += ", obfs=" + obfs;
        if (!host.empty())
          proxy += ", obfs-host=" + host;
      }
      if (x.SnellVersion != 0)
        proxy += ", version=" + std::to_string(x.SnellVersion);
      break;
    case ProxyType::Hysteria2:
      if (surge_ver < 4)
        continue;
      proxy = "hysteria2, " + hostname + ", " + port + ", password=" + password;
      if (!x.DownMbps.empty())
      {
        if (!isNumeric(x.DownMbps))
        {
          size_t pos = x.DownMbps.find(search);
          if (pos != std::string::npos)
          {
            x.DownMbps.replace(pos, search.length(), "");
          }
        }
        proxy += ", download-bandwidth=" + x.DownMbps;
      }

      if (!scv.is_undef())
        proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
      if (!x.Fingerprint.empty())
        proxy += ",server-cert-fingerprint-sha256=" + x.Fingerprint;
      if (!x.ServerName.empty())
        proxy += ",sni=" + x.ServerName;
      if (!x.Ports.empty())
        proxy += ",port-hopping=" + x.Ports;
      break;
    case ProxyType::WireGuard:
      if (surge_ver < 4 && surge_ver != -3)
        continue;
      section = randomStr(5);
      real_section = "WireGuard " + section;
      proxy = "wireguard, section-name=" + section;
      if (!x.TestUrl.empty())
        proxy += ", test-url=" + x.TestUrl;
      ini.set(real_section, "private-key", x.PrivateKey);
      ini.set(real_section, "self-ip", x.SelfIP);
      if (!x.SelfIPv6.empty())
        ini.set(real_section, "self-ip-v6", x.SelfIPv6);
      if (!x.PreSharedKey.empty())
        ini.set(real_section, "preshared-key", x.PreSharedKey);
      if (!x.DnsServers.empty())
        ini.set(real_section, "dns-server", join(x.DnsServers, ","));
      if (x.Mtu > 0)
        ini.set(real_section, "mtu", std::to_string(x.Mtu));
      if (x.KeepAlive > 0)
        ini.set(real_section, "keepalive", std::to_string(x.KeepAlive));
      ini.set(real_section, "peer", "(" + generatePeer(x) + ")");
      break;
    default:
      continue;
    }

    if (!tfo.is_undef())
      proxy += ", tfo=" + tfo.get_str();
    if (!udp.is_undef())
      proxy += ", udp-relay=" + udp.get_str();
    if (underlying_proxy != "")
      proxy += ", underlying-proxy=" + underlying_proxy;
    if (ext.nodelist)
      output_nodelist += x.Remark + " = " + proxy + "\n";
    else
    {
      ini.set("{NONAME}", x.Remark + " = " + proxy);
      nodelist.emplace_back(x);
    }
    remarks_list.emplace_back(x.Remark);
  }

  if (ext.nodelist)
    return output_nodelist;

  ini.set_current_section("Proxy Group");
  ini.erase_section();
  for (const ProxyGroupConfig &x : extra_proxy_group)
  {
    string_array filtered_nodelist;
    std::string group;

    switch (x.Type)
    {
    case ProxyGroupType::Select:
    case ProxyGroupType::Smart:
    case ProxyGroupType::URLTest:
    case ProxyGroupType::Fallback:
      break;
    case ProxyGroupType::LoadBalance:
      if (surge_ver < 1 && surge_ver != -3)
        continue;
      break;
    case ProxyGroupType::SSID:
      group = x.TypeStr() + ",default=" + x.Proxies[0] + ",";
      group += join(x.Proxies.begin() + 1, x.Proxies.end(), ",");
      ini.set("{NONAME}", x.Name + " = " + group); // insert order
      continue;
    default:
      continue;
    }

    for (const auto &y : x.Proxies)
      groupGenerate(y, nodelist, filtered_nodelist, true, ext);

    if (filtered_nodelist.empty())
      filtered_nodelist.emplace_back("DIRECT");

    if (filtered_nodelist.size() == 1)
    {
      group = toLower(filtered_nodelist[0]);
      switch (hash_(group))
      {
      case "direct"_hash:
      case "reject"_hash:
      case "reject-tinygif"_hash:
        ini.set("Proxy", "{NONAME}", x.Name + " = " + group);
        continue;
      }
    }

    group = x.TypeStr() + ",";
    group += join(filtered_nodelist, ",");
    if (x.Type == ProxyGroupType::URLTest || x.Type == ProxyGroupType::Fallback ||
        x.Type == ProxyGroupType::LoadBalance)
    {
      group += ",url=" + x.Url + ",interval=" + std::to_string(x.Interval);
      if (x.Tolerance > 0)
        group += ",tolerance=" + std::to_string(x.Tolerance);
      if (x.Timeout > 0)
        group += ",timeout=" + std::to_string(x.Timeout);
      if (!x.Persistent.is_undef())
        group += ",persistent=" + x.Persistent.get_str();
      if (!x.EvaluateBeforeUse.is_undef())
        group += ",evaluate-before-use=" + x.EvaluateBeforeUse.get_str();
    }

    ini.set("{NONAME}", x.Name + " = " + group); // insert order
  }

  if (ext.enable_rule_generator)
    rulesetToSurge(ini, ruleset_content_array, surge_ver, ext.overwrite_original_rules,
                   ext.managed_config_prefix);

  return ini.to_string();
}

std::string proxyToSingle(std::vector<Proxy> &nodes, int types, extra_settings &ext)
{
  /// types: SS=1 SSR=2 VMess=4 Trojan=8,hysteria2=16,vless=32,TUIC=64
  std::string proxyStr, allLinks;
  bool ss = GETBIT(types, 1), ssr = GETBIT(types, 2), vmess = GETBIT(types, 3), trojan = GETBIT(types, 4), hysteria2 = GETBIT(types, 5), vless = GETBIT(types, 6), tuic = GETBIT(types, 7);

  for (Proxy &x : nodes)
  {
    std::string remark = x.Remark;
    std::string &hostname = x.Hostname, &sni = x.ServerName, &password = x.Password, &method = x.EncryptMethod, &plugin = x.Plugin, &pluginopts = x.PluginOption, &protocol = x.Protocol, &protoparam = x.ProtocolParam, &flow = x.Flow, &pbk = x.PublicKey, &sid = x.ShortId, &fp = x.Fingerprint,
                &packet_encoding = x.PacketEncoding, &fake_type = x.FakeType, &mode = x.GRPCMode, &xhttp_mode = x.XhttpMode,
                &obfs = x.OBFS, &obfsparam = x.OBFSParam, &obfsPassword = x.OBFSPassword, &id = x.UserId, &transproto = x.TransferProtocol, &host = x.Host, &tls = x.TLSStr, &path = x.Path, &faketype = x.FakeType, &ports = x.Ports;
    bool &tlssecure = x.TLSSecure;
    std::vector<string> alpns = x.AlpnList;
    std::string port = std::to_string(x.Port);
    std::string aid = std::to_string(x.AlterId);
    switch (x.Type)
    {
    case ProxyType::Shadowsocks:
      if (ss)
      {
        proxyStr = "ss://" + urlSafeBase64Encode(method + ":" + password) + "@" + hostname + ":" + port;
        if (!plugin.empty() && !pluginopts.empty())
        {
          proxyStr += "/?plugin=" + urlEncode(plugin + ";" + pluginopts);
        }
        proxyStr += "#" + urlEncode(remark);
      }
      else if (ssr)
      {
        if (std::find(ssr_ciphers.begin(), ssr_ciphers.end(), method) != ssr_ciphers.end() &&
            plugin.empty())
          proxyStr = "ssr://" + urlSafeBase64Encode(
                                    hostname + ":" + port + ":origin:" + method + ":plain:" +
                                    urlSafeBase64Encode(password) + "/?group=" + urlSafeBase64Encode(x.Group) + "&remarks=" + urlSafeBase64Encode(remark));
      }
      else
        continue;
      break;
    case ProxyType::ShadowsocksR:
      if (ssr)
      {
        proxyStr = "ssr://" + urlSafeBase64Encode(
                                  hostname + ":" + port + ":" + protocol + ":" + method + ":" + obfs + ":" +
                                  urlSafeBase64Encode(password) + "/?group=" + urlSafeBase64Encode(x.Group) + "&remarks=" + urlSafeBase64Encode(remark) + "&obfsparam=" + urlSafeBase64Encode(obfsparam) + "&protoparam=" +
                                  urlSafeBase64Encode(protoparam));
      }
      else if (ss)
      {
        if (std::find(ss_ciphers.begin(), ss_ciphers.end(), method) != ss_ciphers.end() &&
            protocol == "origin" && obfs == "plain")
          proxyStr =
              "ss://" + urlSafeBase64Encode(method + ":" + password) + "@" + hostname + ":" +
              port +
              "#" + urlEncode(remark);
      }
      else
        continue;
      break;
    case ProxyType::VMess:
      if (!vmess)
        continue;
      proxyStr = "vmess://" + base64Encode(
                                  vmessLinkConstruct(remark, hostname, port, faketype, id, aid, transproto, path, host,
                                                     tlssecure ? "tls" : ""));
      break;
    case ProxyType::Hysteria2:
    {
      if (!hysteria2)
        continue;
      // For hysteria2, handle port range with mport parameter
      if (ports.empty()) {
        // Single port case
        proxyStr = "hysteria2://" + password + "@" + hostname + ":" + port + "?insecure=" +
                   (x.AllowInsecure.get() ? "1" : "0");
      } else {
        // Port range case - use mport parameter
        proxyStr = "hysteria2://" + password + "@" + hostname + ":443?mport=" + ports + "&insecure=" +
                   (x.AllowInsecure.get() ? "1" : "0");
      }
      if (!obfsparam.empty())
      {
        proxyStr += "&obfs=" + obfsparam;
        if (!obfsPassword.empty())
        {
          proxyStr += "&obfs-password=" + obfsPassword;
        }
      }
      if (!sni.empty())
      {
        proxyStr += "&sni=" + sni;
      }
      proxyStr += "#" + urlEncode(remark);
      break;
    }
    case ProxyType::VLESS:
    {
      if (!vless)
        continue;
      // tls = getUrlArg(addition, "security");
      // net = getUrlArg(addition, "type");
      // flow = getUrlArg(addition, "flow");
      // pbk = getUrlArg(addition, "pbk");
      // sid = getUrlArg(addition, "sid");
      // fp = getUrlArg(addition, "fp");
      // std::string packet_encoding = getUrlArg(addition, "packet-encoding");
      // std::string alpn = getUrlArg(addition, "alpn");
      proxyStr = "vless://" + (id.empty() ? "00000000-0000-0000-0000-000000000000" : id) + "@" + hostname + ":" + port;
      
      std::string params = "";
      if (!method.empty())
      {
        params += (params.empty() ? "?" : "&") + std::string("encryption=") + method;
      }
      if (!tls.empty())
      {
        if (!pbk.empty())
        {
          params += (params.empty() ? "?" : "&") + std::string("security=reality");
        }
        else
        {
          params += (params.empty() ? "?" : "&") + std::string("security=") + tls;
        }
      }

      if (!flow.empty())
      {
        params += (params.empty() ? "?" : "&") + std::string("flow=") + flow;
      }
      if (!pbk.empty())
      {
        params += (params.empty() ? "?" : "&") + std::string("pbk=") + pbk;
        if (!x.SupportX25519MLKEM768.is_undef())
          params += "&support-x25519mlkem768=" + x.SupportX25519MLKEM768.get_str();
      }
      if (!sid.empty())
      {
        params += (params.empty() ? "?" : "&") + std::string("sid=") + sid;
      }
      if (!fp.empty())
      {
        params += (params.empty() ? "?" : "&") + std::string("fp=") + fp;
      }
      if (!packet_encoding.empty())
      {
        params += (params.empty() ? "?" : "&") + std::string("packet-encoding=") + packet_encoding;
      }
      if (!x.Ech.empty())
      {
        params += (params.empty() ? "?" : "&") + std::string("ech=") + urlEncode(x.Ech);
      }
      if (!x.ClashEchConfig.empty())
      {
        params += (params.empty() ? "?" : "&") + std::string("clashEchConfig=") + urlEncode(x.ClashEchConfig);
      }
      if (!x.ClashEchDnsServer.empty())
      {
        params += (params.empty() ? "?" : "&") + std::string("clashEchDnsServer=") + urlEncode(x.ClashEchDnsServer);
      }
      if (!x.ClashEchQueryServerName.empty())
      {
        params += (params.empty() ? "?" : "&") + std::string("clashEchQueryServerName=") + urlEncode(x.ClashEchQueryServerName);
      }
      if (!alpns.empty())
      {
        params += (params.empty() ? "?" : "&") + std::string("alpn=") + alpns[0];
      }
      if (!sni.empty())
      {
        params += (params.empty() ? "?" : "&") + std::string("sni=") + sni;
      }
      
      if (!transproto.empty())
      {
        params += (params.empty() ? "?" : "&") + std::string("type=") + transproto;
        switch (hash_(transproto))
        {
        case "tcp"_hash:
        case "ws"_hash:
        case "h2"_hash:
          params += "&headerType=" + fake_type;
          if (!host.empty())
          {
            params += "&host=" + host;
          }
          params += "&path=" + urlEncode(path.empty() ? "/" : path);
          break;
        case "xhttp"_hash:
          params += "&headerType=" + fake_type;
          if (!host.empty())
          {
            params += "&host=" + host;
          }
          params += "&path=" + urlEncode(path.empty() ? "/" : path);
          if (!xhttp_mode.empty())
          {
            params += "&mode=" + xhttp_mode;
          }
          if (const std::string extra = buildVlessXhttpExtra(x); !extra.empty())
          {
            params += "&extra=" + extra;
          }
          break;
        case "grpc"_hash:
          if (!x.GRPCServiceName.empty())
          {
            params += "&serviceName=" + urlEncode(x.GRPCServiceName);
          }
          else if (!path.empty())
          {
            params += "&serviceName=" + urlEncode(path);
          }
          params += "&mode=" + ((mode.empty() || mode == "gun") ? "multi" : mode);
          break;
        case "quic"_hash:
          params += "&headerType=" + fake_type;
          params += "&quicSecurity=" + (host.empty() ? sni : host);
          params += "&key=" + path;
          break;
        default:
          break;
        }
      }
      
      for (const auto &[key, value] : x.Smux)
      {
        String param = key == "enabled" ? "smux" : "smux-" + key;
        const auto dot = param.find('.');
        if (dot != String::npos) param[dot] = '-';
        params += (params.empty() ? "?" : "&") + param + "=" + urlEncode(value);
      }
      proxyStr += params;
      proxyStr += "#" + urlEncode(remark);
      break;
    }
    case ProxyType::Trojan:
      if (!trojan)
        continue;
      proxyStr = "trojan://" + password + "@" + hostname + ":" + port + "?allowInsecure=" +
                 (x.AllowInsecure.get() ? "1" : "0");
      if (!sni.empty())
      {
        proxyStr += "&sni=" + sni;
      }
      else if (!host.empty())
      {
        proxyStr += "&sni=" + host;
      }
      if (transproto == "ws")
      {
        proxyStr += "&ws=1";
        if (!path.empty())
          proxyStr += "&wspath=" + urlEncode(path);
      }
      proxyStr += "#" + urlEncode(remark);
      break;
    case ProxyType::TUIC:
    {
      if (!tuic)
        continue;
      proxyStr = "tuic://" + id + ":" + password + "@" + hostname + ":" + port;

      std::string params;
      if (!x.CongestionControl.empty())
      {
        params += (params.empty() ? "?" : "&") + std::string("congestion_control=") + x.CongestionControl;
      }
      if (!x.UdpRelayMode.empty())
      {
        params += (params.empty() ? "?" : "&") + std::string("udp_relay_mode=") + x.UdpRelayMode;
      }
      if (!x.AllowInsecure.is_undef())
      {
        params += (params.empty() ? "?" : "&") + std::string("insecure=") + (x.AllowInsecure.get() ? "1" : "0");
      }
      if (!sni.empty())
      {
        params += (params.empty() ? "?" : "&") + std::string("sni=") + sni;
      }
      if (!x.Alpn.empty())
      {
        params += (params.empty() ? "?" : "&") + std::string("alpn=") + x.Alpn;
      }

      proxyStr += params;
      proxyStr += "#" + urlEncode(remark);
      break;
    }
    default:
      continue;
    }
    allLinks += proxyStr + "\n";
  }

  if (ext.nodelist)
    return allLinks;
  return base64Encode(allLinks);
}

std::string proxyToSSSub(std::string base_conf, std::vector<Proxy> &nodes, extra_settings &ext)
{
  using namespace rapidjson_ext;
  rapidjson::Document base;

  auto &alloc = base.GetAllocator();

  base_conf = trimWhitespace(base_conf);
  if (base_conf.empty())
    base_conf = "{}";
  rapidjson::ParseResult result = base.Parse(base_conf.data());
  if (!result)
    writeLog(0, std::string("SIP008 base loader failed with error: ") + rapidjson::GetParseError_En(result.Code()) + " (" + std::to_string(result.Offset()) + ")", LOG_LEVEL_ERROR);

  rapidjson::Value proxies(rapidjson::kArrayType);
  for (Proxy &x : nodes)
  {
    std::string &remark = x.Remark;
    std::string &hostname = x.Hostname;
    std::string &password = x.Password;
    std::string &method = x.EncryptMethod;
    std::string &plugin = x.Plugin;
    std::string &pluginopts = x.PluginOption;
    std::string &protocol = x.Protocol;
    std::string &obfs = x.OBFS;

    switch (x.Type)
    {
    case ProxyType::Shadowsocks:
      if (plugin == "simple-obfs")
        plugin = "obfs-local";
      break;
    case ProxyType::ShadowsocksR:
      if (std::find(ss_ciphers.begin(), ss_ciphers.end(), method) == ss_ciphers.end() ||
          protocol != "origin" || obfs != "plain")
        continue;
      break;
    default:
      continue;
    }
    rapidjson::Value proxy(rapidjson::kObjectType);
    proxy.CopyFrom(base, alloc) | AddMemberOrReplace("remarks", rapidjson::Value(remark.c_str(), remark.size()), alloc) | AddMemberOrReplace("server", rapidjson::Value(hostname.c_str(), hostname.size()), alloc) | AddMemberOrReplace("server_port", rapidjson::Value(x.Port), alloc) | AddMemberOrReplace("method", rapidjson::Value(method.c_str(), method.size()), alloc) | AddMemberOrReplace("password", rapidjson::Value(password.c_str(), password.size()), alloc) | AddMemberOrReplace("plugin", rapidjson::Value(plugin.c_str(), plugin.size()), alloc) | AddMemberOrReplace("plugin_opts", rapidjson::Value(pluginopts.c_str(), pluginopts.size()), alloc);
    proxies.PushBack(proxy, alloc);
  }
  return proxies | SerializeObject();
}

std::string
proxyToQuan(std::vector<Proxy> &nodes, const std::string &base_conf,
            std::vector<RulesetContent> &ruleset_content_array,
            const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
  INIReader ini;
  ini.store_any_line = true;
  if (!ext.nodelist && ini.parse(base_conf) != 0)
  {
    writeLog(0, "Quantumult base loader failed with error: " + ini.get_last_error(), LOG_LEVEL_ERROR);
    return "";
  }

  proxyToQuan(nodes, ini, ruleset_content_array, extra_proxy_group, ext);

  if (ext.nodelist)
  {
    string_array allnodes;
    std::string allLinks;
    ini.get_all("SERVER", "{NONAME}", allnodes);
    if (!allnodes.empty())
      allLinks = join(allnodes, "\n");
    return base64Encode(allLinks);
  }
  return ini.to_string();
}

void proxyToQuan(std::vector<Proxy> &nodes, INIReader &ini, std::vector<RulesetContent> &ruleset_content_array,
                 const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
  std::string proxyStr;
  std::vector<Proxy> nodelist;
  string_array remarks_list;

  ini.set_current_section("SERVER");
  ini.erase_section();
  for (Proxy &x : nodes)
  {
    if (ext.append_proxy_type)
    {
      std::string type = getProxyTypeName(x.Type);
      x.Remark = "[" + type + "] " + x.Remark;
    }

    processRemark(x.Remark, remarks_list);

    std::string &hostname = x.Hostname, &method = x.EncryptMethod, &password = x.Password, &id = x.UserId, &transproto = x.TransferProtocol, &host = x.Host, &path = x.Path, &edge = x.Edge, &protocol = x.Protocol,
                &protoparam = x.ProtocolParam, &obfs = x.OBFS, &obfsparam = x.OBFSParam, &plugin = x.Plugin, &pluginopts = x.PluginOption, &username = x.Username;
    std::string port = std::to_string(x.Port);
    bool &tlssecure = x.TLSSecure;
    tribool scv;

    switch (x.Type)
    {
    case ProxyType::VMess:
      scv = ext.skip_cert_verify;
      scv.define(x.AllowInsecure);

      if (method == "auto")
        method = "chacha20-ietf-poly1305";
      proxyStr =
          x.Remark + " = vmess, " + hostname + ", " + port + ", " + method + ", \"" + id +
          "\", group=" +
          x.Group;
      if (tlssecure)
      {
        proxyStr += ", over-tls=true, tls-host=" + host;
        if (!scv.is_undef())
          proxyStr += ", certificate=" + std::string(scv.get() ? "0" : "1");
      }
      if (transproto == "ws")
      {
        proxyStr += ", obfs=ws, obfs-path=\"" + path + "\", obfs-header=\"Host: " + host;
        if (!edge.empty())
          proxyStr += "[Rr][Nn]Edge: " + edge;
        proxyStr += "\"";
      }

      if (ext.nodelist)
        proxyStr = "vmess://" + urlSafeBase64Encode(proxyStr);
      break;
    case ProxyType::ShadowsocksR:
      if (ext.nodelist)
      {
        proxyStr = "ssr://" + urlSafeBase64Encode(
                                  hostname + ":" + port + ":" + protocol + ":" + method + ":" + obfs + ":" +
                                  urlSafeBase64Encode(password) + "/?group=" + urlSafeBase64Encode(x.Group) + "&remarks=" + urlSafeBase64Encode(x.Remark) + "&obfsparam=" + urlSafeBase64Encode(obfsparam) + "&protoparam=" +
                                  urlSafeBase64Encode(protoparam));
      }
      else
      {
        proxyStr = x.Remark + " = shadowsocksr, " + hostname + ", " + port + ", " + method + ", \"" +
                   password + "\", group=" + x.Group + ", protocol=" + protocol + ", obfs=" + obfs;
        if (!protoparam.empty())
          proxyStr += ", protocol_param=" + protoparam;
        if (!obfsparam.empty())
          proxyStr += ", obfs_param=" + obfsparam;
      }
      break;
    case ProxyType::Shadowsocks:
      if (ext.nodelist)
      {
        proxyStr = "ss://" + urlSafeBase64Encode(method + ":" + password) + "@" + hostname + ":" + port;
        if (!plugin.empty() && !pluginopts.empty())
        {
          proxyStr += "/?plugin=" + urlEncode(plugin + ";" + pluginopts);
        }
        proxyStr += "&group=" + urlSafeBase64Encode(x.Group) + "#" + urlEncode(x.Remark);
      }
      else
      {
        proxyStr =
            x.Remark + " = shadowsocks, " + hostname + ", " + port + ", " + method + ", \"" +
            password +
            "\", group=" + x.Group;
        if (plugin == "obfs-local" && !pluginopts.empty())
        {
          proxyStr += ", " + replaceAllDistinct(pluginopts, ";", ", ");
        }
      }
      break;
    case ProxyType::HTTP:
    case ProxyType::HTTPS:
      proxyStr =
          x.Remark + " = http, upstream-proxy-address=" + hostname + ", upstream-proxy-port=" + port +
          ", group=" + x.Group;
      if (!username.empty() && !password.empty())
        proxyStr += ", upstream-proxy-auth=true, upstream-proxy-username=" + username +
                    ", upstream-proxy-password=" + password;
      else
        proxyStr += ", upstream-proxy-auth=false";

      if (tlssecure)
      {
        proxyStr += ", over-tls=true";
        if (!host.empty())
          proxyStr += ", tls-host=" + host;
        if (!scv.is_undef())
          proxyStr += ", certificate=" + std::string(scv.get() ? "0" : "1");
      }

      if (ext.nodelist)
        proxyStr = "http://" + urlSafeBase64Encode(proxyStr);
      break;
    case ProxyType::SOCKS5:
      proxyStr = x.Remark + " = socks, upstream-proxy-address=" + hostname + ", upstream-proxy-port=" +
                 port +
                 ", group=" + x.Group;
      if (!username.empty() && !password.empty())
        proxyStr += ", upstream-proxy-auth=true, upstream-proxy-username=" + username +
                    ", upstream-proxy-password=" + password;
      else
        proxyStr += ", upstream-proxy-auth=false";

      if (tlssecure)
      {
        proxyStr += ", over-tls=true";
        if (!host.empty())
          proxyStr += ", tls-host=" + host;
        if (!scv.is_undef())
          proxyStr += ", certificate=" + std::string(scv.get() ? "0" : "1");
      }

      if (ext.nodelist)
        proxyStr = "socks://" + urlSafeBase64Encode(proxyStr);
      break;
    default:
      continue;
    }

    ini.set("{NONAME}", proxyStr);
    remarks_list.emplace_back(x.Remark);
    nodelist.emplace_back(x);
  }

  if (ext.nodelist)
    return;

  ini.set_current_section("POLICY");
  ini.erase_section();

  for (const ProxyGroupConfig &x : extra_proxy_group)
  {
    string_array filtered_nodelist;
    std::string type;
    std::string singlegroup;
    std::string name, proxies;

    switch (x.Type)
    {
    case ProxyGroupType::Select:
    case ProxyGroupType::Fallback:
      type = "static";
      break;
    case ProxyGroupType::URLTest:
      type = "auto";
      break;
    case ProxyGroupType::LoadBalance:
      type = "balance, round-robin";
      break;
    case ProxyGroupType::SSID:
    {
      singlegroup = x.Name + " : wifi = " + x.Proxies[0];
      std::string content, celluar, celluar_matcher = R"(^(.*?),?celluar\s?=\s?(.*?)(,.*)$)", rem_a, rem_b;
      for (auto iter = x.Proxies.begin() + 1; iter != x.Proxies.end(); iter++)
      {
        if (regGetMatch(*iter, celluar_matcher, 4, 0, &rem_a, &celluar, &rem_b))
        {
          content += *iter + "\n";
          continue;
        }
        content += rem_a + rem_b + "\n";
      }
      if (!celluar.empty())
        singlegroup += ", celluar = " + celluar;
      singlegroup += "\n" + replaceAllDistinct(trimOf(content, ','), ",", "\n");
      ini.set("{NONAME}", base64Encode(singlegroup)); // insert order
    }
      continue;
    default:
      continue;
    }

    for (const auto &y : x.Proxies)
      groupGenerate(y, nodelist, filtered_nodelist, true, ext);

    if (filtered_nodelist.empty())
      filtered_nodelist.emplace_back("direct");

    if (filtered_nodelist.size() < 2) // force groups with 1 node to be static
      type = "static";

    proxies = join(filtered_nodelist, "\n");

    singlegroup = x.Name + " : " + type;
    if (type == "static")
      singlegroup += ", " + filtered_nodelist[0];
    singlegroup += "\n" + proxies + "\n";
    ini.set("{NONAME}", base64Encode(singlegroup));
  }

  if (ext.enable_rule_generator)
    rulesetToSurge(ini, ruleset_content_array, -2, ext.overwrite_original_rules, "");
}

std::string proxyToQuanX(std::vector<Proxy> &nodes, const std::string &base_conf,
                         std::vector<RulesetContent> &ruleset_content_array,
                         const ProxyGroupConfigs &extra_proxy_group,
                         extra_settings &ext)
{
  INIReader ini;
  ini.store_any_line = true;
  ini.add_direct_save_section("general");
  ini.add_direct_save_section("dns");
  ini.add_direct_save_section("rewrite_remote");
  ini.add_direct_save_section("rewrite_local");
  ini.add_direct_save_section("task_local");
  ini.add_direct_save_section("mitm");
  ini.add_direct_save_section("server_remote");
  if (!ext.nodelist && ini.parse(base_conf) != 0)
  {
    writeLog(0, "QuantumultX base loader failed with error: " + ini.get_last_error(), LOG_LEVEL_ERROR);
    return "";
  }

  proxyToQuanX(nodes, ini, ruleset_content_array, extra_proxy_group, ext);

  if (ext.nodelist)
  {
    string_array allnodes;
    std::string allLinks;
    ini.get_all("server_local", "{NONAME}", allnodes);
    if (!allnodes.empty())
      allLinks = join(allnodes, "\n");
    return allLinks;
  }
  return ini.to_string();
}

void proxyToQuanX(std::vector<Proxy> &nodes, INIReader &ini, std::vector<RulesetContent> &ruleset_content_array,
                  const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
  std::string proxyStr;
  tribool udp, tfo, scv;
  std::vector<Proxy> nodelist;
  string_array remarks_list;

  ini.set_current_section("server_local");
  ini.erase_section();
  for (Proxy &x : nodes)
  {
    if (ext.append_proxy_type)
    {
      std::string type = getProxyTypeName(x.Type);
      x.Remark = "[" + type + "] " + x.Remark;
    }

    processRemark(x.Remark, remarks_list);

    std::string &hostname = x.Hostname, &method = x.EncryptMethod, &id = x.UserId, &transproto = x.TransferProtocol,
                &host = x.Host, &path = x.Path, &password = x.Password, &plugin = x.Plugin, &pluginopts = x.PluginOption, &protocol = x.Protocol, &protoparam = x.ProtocolParam, &obfs = x.OBFS, &obfsparam = x.OBFSParam, &username = x.Username;
    std::string port = std::to_string(x.Port);
    bool &tlssecure = x.TLSSecure;

    udp = ext.udp;
    tfo = ext.tfo;
    scv = ext.skip_cert_verify;
    udp.define(x.UDP);
    tfo.define(x.TCPFastOpen);
    scv.define(x.AllowInsecure);

    switch (x.Type)
    {
    case ProxyType::VMess:
      if (method == "auto")
        method = "chacha20-ietf-poly1305";
      proxyStr = "vmess = " + hostname + ":" + port + ", method=" + method + ", password=" + id;
      if (x.AlterId != 0)
        proxyStr += ", aead=false";
      if (transproto == "ws")
      {
        if (tlssecure)
          proxyStr += ", obfs=wss";
        else
          proxyStr += ", obfs=ws";
        proxyStr += ", obfs-host=" + host + ", obfs-uri=" + path;
      }
      else if (tlssecure)
        proxyStr += ", obfs=over-tls, obfs-host=" + host;
      break;
    case ProxyType::VLESS:
      if (method == "auto")
        method = "none";
      else
        method = "none";
      proxyStr = "vless = " + hostname + ":" + port + ", method=" + method + ", password=" + id;
      if (x.AlterId != 0)
        proxyStr += ", aead=false";
      if (transproto == "ws")
      {
        if (tlssecure)
          proxyStr += ", obfs=wss";
        else
          proxyStr += ", obfs=ws";
        proxyStr += ", obfs-host=" + host + ", obfs-uri=" + path;
      }
      else if (tlssecure)
        proxyStr += ", obfs=over-tls, obfs-host=" + host;
      if (!x.PublicKey.empty())
      {
        proxyStr += ", reality-base64-pubkey=" + x.PublicKey;
        if (!x.ShortId.empty())
          proxyStr += ", reality-hex-shortid=" + x.ShortId;
      }
      if (!x.Flow.empty())
        proxyStr += ", vless-flow=" + x.Flow;
      break;
    case ProxyType::Shadowsocks:
      proxyStr =
          "shadowsocks = " + hostname + ":" + port + ", method=" + method + ", password=" + password;
      if (!plugin.empty())
      {
        switch (hash_(plugin))
        {
        case "simple-obfs"_hash:
        case "obfs-local"_hash:
          if (!pluginopts.empty())
            proxyStr += ", " + replaceAllDistinct(pluginopts, ";", ", ");
          break;
        case "v2ray-plugin"_hash:
          pluginopts = replaceAllDistinct(pluginopts, ";", "&");
          plugin = getUrlArg(pluginopts, "mode") == "websocket" ? "ws" : "";
          host = getUrlArg(pluginopts, "host");
          path = getUrlArg(pluginopts, "path");
          tlssecure = pluginopts.find("tls") != std::string::npos;
          if (tlssecure && plugin == "ws")
          {
            plugin += 's';
          }
          proxyStr += ", obfs=" + plugin;
          if (!host.empty())
            proxyStr += ", obfs-host=" + host;
          if (!path.empty())
            proxyStr += ", obfs-uri=" + path;
          break;
        default:
          continue;
        }
      }

      break;
    case ProxyType::ShadowsocksR:
      proxyStr =
          "shadowsocks = " + hostname + ":" + port + ", method=" + method + ", password=" + password +
          ", ssr-protocol=" + protocol;
      if (!protoparam.empty())
        proxyStr += ", ssr-protocol-param=" + protoparam;
      proxyStr += ", obfs=" + obfs;
      if (!obfsparam.empty())
        proxyStr += ", obfs-host=" + obfsparam;
      break;
    case ProxyType::HTTP:
    case ProxyType::HTTPS:
      proxyStr =
          "http = " + hostname + ":" + port + ", username=" + (username.empty() ? "none" : username) +
          ", password=" + (password.empty() ? "none" : password);
      if (tlssecure)
      {
        proxyStr += ", over-tls=true";
      }
      else
      {
        proxyStr += ", over-tls=false";
      }
      break;
    case ProxyType::Trojan:
      proxyStr = "trojan = " + hostname + ":" + port + ", password=" + password;
      if (tlssecure)
      {
        proxyStr += ", over-tls=true, tls-host=" + host;
      }
      else
      {
        proxyStr += ", over-tls=false";
      }
      break;
    case ProxyType::SOCKS5:
      proxyStr = "socks5 = " + hostname + ":" + port;
      if (!username.empty() && !password.empty())
      {
        proxyStr += ", username=" + username + ", password=" + password;
        if (tlssecure)
        {
          proxyStr += ", over-tls=true, tls-host=" + host;
        }
        else
        {
          proxyStr += ", over-tls=false";
        }
      }
      break;
    case ProxyType::AnyTLS:
      proxyStr = "anytls = " + hostname + ":" + port + ", password=" + password + ", over-tls=true";
      if (!x.SNI.empty())
        proxyStr += ", tls-host=" + x.SNI;
      else if (!host.empty())
        proxyStr += ", tls-host=" + host;
      if (!scv.is_undef())
        proxyStr += ", tls-verification=" + scv.reverse().get_str();
      if (!x.PublicKey.empty())
      {
        proxyStr += ", reality-base64-pubkey=" + x.PublicKey;
        if (!x.ShortId.empty())
          proxyStr += ", reality-hex-shortid=" + x.ShortId;
      }
      break;
    default:
      continue;
    }
    if (!tfo.is_undef() && x.PublicKey.empty())
      proxyStr += ", fast-open=" + tfo.get_str();
    if (!udp.is_undef())
      proxyStr += ", udp-relay=" + udp.get_str();
    if (tlssecure && !scv.is_undef() &&
        (x.Type != ProxyType::Shadowsocks && x.Type != ProxyType::ShadowsocksR && x.Type != ProxyType::VLESS))
      proxyStr += ", tls-verification=" + scv.reverse().get_str();
    proxyStr += ", tag=" + x.Remark;

    ini.set("{NONAME}", proxyStr);
    remarks_list.emplace_back(x.Remark);
    nodelist.emplace_back(x);
  }

  if (ext.nodelist)
    return;

  string_multimap original_groups;
  ini.set_current_section("policy");
  ini.get_items(original_groups);
  ini.erase_section();

  for (const ProxyGroupConfig &x : extra_proxy_group)
  {
    std::string type;
    string_array filtered_nodelist;

    switch (x.Type)
    {
    case ProxyGroupType::Select:
      type = "static";
      break;
    case ProxyGroupType::URLTest:
      type = "url-latency-benchmark";
      break;
    case ProxyGroupType::Fallback:
      type = "available";
      break;
    case ProxyGroupType::LoadBalance:
      type = "round-robin";
      break;
    case ProxyGroupType::SSID:
      type = "ssid";
      for (const auto &proxy : x.Proxies)
        filtered_nodelist.emplace_back(replaceAllDistinct(proxy, "=", ":"));
      break;
    default:
      continue;
    }

    if (x.Type != ProxyGroupType::SSID)
    {
      for (const auto &y : x.Proxies)
        groupGenerate(y, nodelist, filtered_nodelist, true, ext);

      if (filtered_nodelist.empty())
        filtered_nodelist.emplace_back("direct");

      if (filtered_nodelist.size() < 2) // force groups with 1 node to be static
        type = "static";
    }

    auto iter = std::find_if(original_groups.begin(), original_groups.end(),
                             [&](const string_multimap::value_type &n)
                             {
                               std::string groupdata = n.second;
                               std::string::size_type cpos = groupdata.find(',');
                               if (cpos != std::string::npos)
                                 return trim(groupdata.substr(0, cpos)) == x.Name;
                               else
                                 return false;
                             });
    if (iter != original_groups.end())
    {
      string_array vArray = split(iter->second, ",");
      if (vArray.size() > 1)
      {
        if (trim(vArray[vArray.size() - 1]).find("img-url") == 0)
          filtered_nodelist.emplace_back(trim(vArray[vArray.size() - 1]));
      }
    }

    std::string proxies = join(filtered_nodelist, ", ");

    std::string singlegroup = type + "=" + x.Name + ", " + proxies;
    if (x.Type != ProxyGroupType::Select && x.Type != ProxyGroupType::SSID)
    {
      singlegroup += ", check-interval=" + std::to_string(x.Interval);
      if (x.Tolerance > 0)
        singlegroup += ", tolerance=" + std::to_string(x.Tolerance);
    }
    ini.set("{NONAME}", singlegroup);
  }

  if (ext.enable_rule_generator)
    rulesetToSurge(ini, ruleset_content_array, -1, ext.overwrite_original_rules, ext.managed_config_prefix);
}

std::string proxyToSSD(std::vector<Proxy> &nodes, std::string &group, std::string &userinfo, extra_settings &ext)
{
  rapidjson::StringBuffer sb;
  rapidjson::Writer<rapidjson::StringBuffer> writer(sb);
  int index = 0;

  if (group.empty())
    group = "SSD";

  writer.StartObject();
  writer.Key("airport");
  writer.String(group.data());
  writer.Key("port");
  writer.Int(1);
  writer.Key("encryption");
  writer.String("aes-128-gcm");
  writer.Key("password");
  writer.String("password");
  if (!userinfo.empty())
  {
    std::string data = replaceAllDistinct(userinfo, "; ", "&");
    std::string upload = getUrlArg(data, "upload"), download = getUrlArg(data, "download"), total = getUrlArg(data, "total"), expiry = getUrlArg(data, "expire");
    double used = (to_number(upload, 0.0) + to_number(download, 0.0)) / std::pow(1024, 3) * 1.0, tot =
                                                                                                     to_number(total, 0.0) / std::pow(1024, 3) * 1.0;
    writer.Key("traffic_used");
    writer.Double(used);
    writer.Key("traffic_total");
    writer.Double(tot);
    if (!expiry.empty())
    {
      const time_t rawtime = to_int(expiry);
      char buffer[30];
      struct tm *dt = localtime(&rawtime);
      strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M", dt);
      writer.Key("expiry");
      writer.String(buffer);
    }
  }
  writer.Key("servers");
  writer.StartArray();

  for (Proxy &x : nodes)
  {
    std::string &hostname = x.Hostname, &password = x.Password, &method = x.EncryptMethod, &plugin = x.Plugin, &pluginopts = x.PluginOption, &protocol = x.Protocol, &obfs = x.OBFS;

    switch (x.Type)
    {
    case ProxyType::Shadowsocks:
      if (plugin == "obfs-local")
        plugin = "simple-obfs";
      writer.StartObject();
      writer.Key("server");
      writer.String(hostname.data());
      writer.Key("port");
      writer.Int(x.Port);
      writer.Key("encryption");
      writer.String(method.data());
      writer.Key("password");
      writer.String(password.data());
      writer.Key("plugin");
      writer.String(plugin.data());
      writer.Key("plugin_options");
      writer.String(pluginopts.data());
      writer.Key("remarks");
      writer.String(x.Remark.data());
      writer.Key("id");
      writer.Int(index);
      writer.EndObject();
      break;
    case ProxyType::ShadowsocksR:
      if (std::count(ss_ciphers.begin(), ss_ciphers.end(), method) > 0 && protocol == "origin" &&
          obfs == "plain")
      {
        writer.StartObject();
        writer.Key("server");
        writer.String(hostname.data());
        writer.Key("port");
        writer.Int(x.Port);
        writer.Key("encryption");
        writer.String(method.data());
        writer.Key("password");
        writer.String(password.data());
        writer.Key("remarks");
        writer.String(x.Remark.data());
        writer.Key("id");
        writer.Int(index);
        writer.EndObject();
        break;
      }
      else
        continue;
    default:
      continue;
    }
    index++;
  }
  writer.EndArray();
  writer.EndObject();
  return "ssd://" + base64Encode(sb.GetString());
}

std::string proxyToMellow(std::vector<Proxy> &nodes, const std::string &base_conf,
                          std::vector<RulesetContent> &ruleset_content_array,
                          const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
  INIReader ini;
  ini.store_any_line = true;
  if (ini.parse(base_conf) != 0)
  {
    writeLog(0, "Mellow base loader failed with error: " + ini.get_last_error(), LOG_LEVEL_ERROR);
    return "";
  }

  proxyToMellow(nodes, ini, ruleset_content_array, extra_proxy_group, ext);

  return ini.to_string();
}

void proxyToMellow(std::vector<Proxy> &nodes, INIReader &ini, std::vector<RulesetContent> &ruleset_content_array,
                   const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
  std::string proxy;
  std::string username, password, method;
  std::string plugin, pluginopts;
  std::string id, aid, transproto, faketype, host, path, quicsecure, quicsecret, tlssecure;
  std::string url;
  tribool tfo, scv;
  std::vector<Proxy> nodelist;
  string_array vArray, remarks_list;

  ini.set_current_section("Endpoint");

  for (Proxy &x : nodes)
  {
    if (ext.append_proxy_type)
    {
      std::string type = getProxyTypeName(x.Type);
      x.Remark = "[" + type + "] " + x.Remark;
    }

    processRemark(x.Remark, remarks_list);

    std::string &hostname = x.Hostname, port = std::to_string(x.Port);

    tfo = ext.tfo;
    scv = ext.skip_cert_verify;
    tfo.define(x.TCPFastOpen);
    scv.define(x.AllowInsecure);

    switch (x.Type)
    {
    case ProxyType::Shadowsocks:
      if (!x.Plugin.empty())
        continue;
      proxy = x.Remark + ", ss, ss://" + urlSafeBase64Encode(method + ":" + password) + "@" + hostname +
              ":" +
              port;
      break;
    case ProxyType::VMess:
      proxy = x.Remark + ", vmess1, vmess1://" + id + "@" + hostname + ":" + port;
      if (!path.empty())
        proxy += path;
      proxy += "?network=" + transproto;
      switch (hash_(transproto))
      {
      case "ws"_hash:
        proxy += "&ws.host=" + urlEncode(host);
        break;
      case "http"_hash:
        if (!host.empty())
          proxy += "&http.host=" + urlEncode(host);
        break;
      case "quic"_hash:
        if (!quicsecure.empty())
          proxy += "&quic.security=" + quicsecure + "&quic.key=" + quicsecret;
        break;
      case "kcp"_hash:
      case "tcp"_hash:
        break;
      }
      proxy += "&tls=" + tlssecure;
      if (tlssecure == "true")
      {
        if (!host.empty())
          proxy += "&tls.servername=" + urlEncode(host);
      }
      if (!scv.is_undef())
        proxy += "&tls.allowinsecure=" + scv.get_str();
      if (!tfo.is_undef())
        proxy += "&sockopt.tcpfastopen=" + tfo.get_str();
      break;
    case ProxyType::SOCKS5:
      proxy = x.Remark + ", builtin, socks, address=" + hostname + ", port=" + port + ", user=" +
              username +
              ", pass=" + password;
      break;
    case ProxyType::HTTP:
      proxy = x.Remark + ", builtin, http, address=" + hostname + ", port=" + port + ", user=" +
              username +
              ", pass=" + password;
      break;
    default:
      continue;
    }

    ini.set("{NONAME}", proxy);
    remarks_list.emplace_back(x.Remark);
    nodelist.emplace_back(x);
  }

  ini.set_current_section("EndpointGroup");

  for (const ProxyGroupConfig &x : extra_proxy_group)
  {
    string_array filtered_nodelist;
    url.clear();
    proxy.clear();

    switch (x.Type)
    {
    case ProxyGroupType::Select:
    case ProxyGroupType::URLTest:
    case ProxyGroupType::Fallback:
    case ProxyGroupType::LoadBalance:
      break;
    default:
      continue;
    }

    for (const auto &y : x.Proxies)
      groupGenerate(y, nodelist, filtered_nodelist, false, ext);

    if (filtered_nodelist.empty())
    {
      if (remarks_list.empty())
        filtered_nodelist.emplace_back("DIRECT");
      else
        filtered_nodelist = remarks_list;
    }

    // don't process these for now
    /*
    proxy = vArray[1];
    for(std::string &x : filtered_nodelist)
        proxy += "," + x;
    if(vArray[1] == "url-test" || vArray[1] == "fallback" || vArray[1] == "load-balance")
        proxy += ",url=" + url;
    */

    proxy = x.Name + ", ";
    /*
    for(std::string &y : filtered_nodelist)
        proxy += y + ":";
    proxy = proxy.substr(0, proxy.size() - 1);
    */
    proxy += join(filtered_nodelist, ":");
    proxy += ", latency, interval=300, timeout=6"; // use hard-coded values for now

    ini.set("{NONAME}", proxy); // insert order
  }

  if (ext.enable_rule_generator)
    rulesetToSurge(ini, ruleset_content_array, 0, ext.overwrite_original_rules, "");
}

std::string
proxyToLoon(std::vector<Proxy> &nodes, const std::string &base_conf,
            std::vector<RulesetContent> &ruleset_content_array,
            const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
  INIReader ini;
  std::string output_nodelist;
  std::vector<Proxy> nodelist;

  string_array remarks_list;

  ini.store_any_line = true;
  ini.add_direct_save_section("Plugin");
  if (ini.parse(base_conf) != INIREADER_EXCEPTION_NONE && !ext.nodelist)
  {
    writeLog(0, "Loon base loader failed with error: " + ini.get_last_error(), LOG_LEVEL_ERROR);
    return "";
  }

  ini.set_current_section("Proxy");
  ini.erase_section();

  for (Proxy &x : nodes)
  {
    if (ext.append_proxy_type)
    {
      std::string type = getProxyTypeName(x.Type);
      x.Remark = "[" + type + "] " + x.Remark;
    }
    processRemark(x.Remark, remarks_list);

    std::string &hostname = x.Hostname, &username = x.Username, &password = x.Password, &method = x.EncryptMethod, &plugin = x.Plugin, &pluginopts = x.PluginOption, &id = x.UserId, &transproto = x.TransferProtocol, &host = x.Host, &path = x.Path, &protocol = x.Protocol, &protoparam = x.ProtocolParam, &obfs = x.OBFS, &obfsparam = x.OBFSParam, flow = x.Flow, pk = x.PublicKey, shortId = x.ShortId, sni = x.ServerName;
    std::string port = std::to_string(x.Port), aid = std::to_string(x.AlterId);
    bool &tlssecure = x.TLSSecure;

    tribool scv = ext.skip_cert_verify;
    scv.define(x.AllowInsecure);
    tribool udp = x.UDP.is_undef() ? ext.udp.is_undef() ? false : ext.udp.get() : x.UDP.get();
    std::string proxy;

    switch (x.Type)
    {
    case ProxyType::Shadowsocks:
      proxy = "Shadowsocks," + hostname + "," + port + "," + method + ",\"" + password + "\"";
      if (plugin == "simple-obfs" || plugin == "obfs-local")
      {
        if (!pluginopts.empty())
          proxy += "," +
                   replaceAllDistinct(replaceAllDistinct(pluginopts, ";obfs-host=", ","), "obfs=",
                                      "");
      }
      else if (!plugin.empty())
        continue;
      break;
    case ProxyType::VMess:
      if (method == "auto")
        method = "chacha20-ietf-poly1305";

      proxy = "vmess," + hostname + "," + port + "," + method + ",\"" + id + "\",over-tls=" +
              (tlssecure ? "true" : "false");
      if (tlssecure)
        proxy += ",tls-name=" + host;
      switch (hash_(transproto))
      {
      case "tcp"_hash:
        proxy += ",transport=tcp";
        break;
      case "ws"_hash:
        proxy += ",transport=ws,path=" + path + ",host=" + host;
        break;
      default:
        continue;
      }
      if (!scv.is_undef())
        proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
      break;
    case ProxyType::VLESS:
      if (flow != "xtls-rprx-vision")
      {
        if (transproto == "ws")
        {
          proxy = "VLESS," + hostname + "," + port + ",\"" + id + "\"" +
                  ",path=" + path + ",host=" + host + ",transport=" + transproto +
                  ",udp=" + (udp.get() ? "true" : "false") + ",over-tls=" + (tlssecure ? "true" : "false") + ",sni=" + sni;
        }
        else
        {
          continue;
        }
      }
      else
      {
        proxy = "VLESS," + hostname + "," + port + ",\"" + id + "\",flow=" + flow + ",public-key=\"" + pk +
                "\",short-id=" + shortId + ",udp=" + (udp.get() ? "true" : "false") + ",over-tls=" + (tlssecure ? "true" : "false") + ",sni=" + sni;
      }

      switch (hash_(transproto))
      {
      case "tcp"_hash:
        proxy += ",transport=tcp";
        break;
      default:
        if (transproto != "ws")
        {
          continue;
        }
        else
        {
          break;
          ;
        }
      }
      if (!scv.is_undef())
        proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
      break;
    case ProxyType::ShadowsocksR:
      proxy = "ShadowsocksR," + hostname + "," + port + "," + method + ",\"" + password + "\",protocol=" +
              protocol + ",protocol-param=" + protoparam + ",obfs=" + obfs + ",obfs-param=" + obfsparam;
      break;
    case ProxyType::HTTP:
      proxy = "http," + hostname + "," + port + "," + username + ",\"" + password + "\"";
      break;
    case ProxyType::HTTPS:
      proxy = "https," + hostname + "," + port + "," + username + ",\"" + password + "\"";
      if (!host.empty())
        proxy += ",tls-name=" + host;
      if (!scv.is_undef())
        proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
      break;
    case ProxyType::Trojan:
      proxy = "trojan," + hostname + "," + port + ",\"" + password + "\"";
      if (!host.empty())
        proxy += ",tls-name=" + host;
      if (!scv.is_undef())
        proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
      break;
    case ProxyType::SOCKS5:
      proxy = "socks5," + hostname + "," + port;
      if (!username.empty() && !password.empty())
        proxy += "," + username + ",\"" + password + "\"";
      proxy += ",over-tls=" + std::string(tlssecure ? "true" : "false");
      if (tlssecure)
      {
        if (!host.empty())
          proxy += ",tls-name=" + host;
        if (!scv.is_undef())
          proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
      }
      break;
    case ProxyType::WireGuard:
      proxy = "wireguard, interface-ip=" + x.SelfIP;
      if (!x.SelfIPv6.empty())
        proxy += ", interface-ipv6=" + x.SelfIPv6;
      proxy += ", private-key=" + x.PrivateKey;
      for (const auto &y : x.DnsServers)
      {
        if (isIPv4(y))
          proxy += ", dns=" + y;
        else if (isIPv6(y))
          proxy += ", dnsv6=" + y;
      }
      if (x.Mtu > 0)
        proxy += ", mtu=" + std::to_string(x.Mtu);
      if (x.KeepAlive > 0)
        proxy += ", keepalive=" + std::to_string(x.KeepAlive);
      proxy += ", peers=[{" + generatePeer(x, true) + "}]";
      break;
    case ProxyType::Hysteria2:
      proxy = "Hysteria2," + hostname + "," + port + ",\"" + password + "\"";
      if (!x.ServerName.empty())
      {
        proxy += ",sni=" + x.ServerName;
      }
      if (!x.UpMbps.empty())
      {
        std::string search = " Mbps";
        size_t pos = x.UpMbps.find(search);
        if (pos != std::string::npos)
        {
          x.UpMbps.replace(pos, search.length(), "");
        }
        else
        {
          search = "Mbps";
          pos = x.UpMbps.find(search);
          if (pos != std::string::npos)
          {
            x.UpMbps.replace(pos, search.length(), "");
          }
        }
        proxy += ",download-bandwidth=" + x.UpMbps;
      }
      else
      {
        proxy += ",download-bandwidth=100";
      }
      if (!scv.is_undef())
        proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
      break;
    default:
      continue;
    }

    if (ext.tfo)
    {
      proxy += ",fast-open=true";
    }
    else
    {
      if (x.Type == ProxyType::Hysteria2)
      {
        proxy += ",fast-open=false";
      }
    }
    if (ext.udp)
    {
      proxy += ",udp=true";
    }
    else
    {
      if (x.Type == ProxyType::Hysteria2)
      {
        proxy += ",udp=true";
      }
    }

    if (ext.nodelist)
      output_nodelist += x.Remark + " = " + proxy + "\n";
    else
    {
      ini.set("{NONAME}", x.Remark + " = " + proxy);
      nodelist.emplace_back(x);
      remarks_list.emplace_back(x.Remark);
    }
  }

  if (ext.nodelist)
    return output_nodelist;

  string_multimap original_groups;
  ini.set_current_section("Proxy Group");
  ini.get_items(original_groups);
  ini.erase_section();

  for (const ProxyGroupConfig &x : extra_proxy_group)
  {
    string_array filtered_nodelist;
    std::string group, group_extra;

    switch (x.Type)
    {
    case ProxyGroupType::Select:
    case ProxyGroupType::LoadBalance:
    case ProxyGroupType::URLTest:
    case ProxyGroupType::Fallback:
      break;
    case ProxyGroupType::SSID:
      if (x.Proxies.size() < 2)
        continue;
      group = x.TypeStr() + ",default=" + x.Proxies[0] + ",";
      group += join(x.Proxies.begin() + 1, x.Proxies.end(), ",");
      ini.set("{NONAME}", x.Name + " = " + group); // insert order
      continue;
    default:
      continue;
    }

    for (const auto &y : x.Proxies)
      groupGenerate(y, nodelist, filtered_nodelist, true, ext);

    if (filtered_nodelist.empty())
      filtered_nodelist.emplace_back("DIRECT");

    auto iter = std::find_if(original_groups.begin(), original_groups.end(),
                             [&](const string_multimap::value_type &n)
                             {
                               return trim(n.first) == x.Name;
                             });

    if (iter != original_groups.end())
    {
      string_array vArray = split(iter->second, ",");
      if (vArray.size() > 1)
      {
        if (trim(vArray[vArray.size() - 1]).find("img-url") == 0)
          filtered_nodelist.emplace_back(trim(vArray[vArray.size() - 1]));
      }
    }

    group = x.TypeStr() + ",";
    /*
    for(std::string &y : filtered_nodelist)
        group += "," + y;
    */
    group += join(filtered_nodelist, ",");
    if (x.Type != ProxyGroupType::Select)
    {
      group += ",url=" + x.Url + ",interval=" + std::to_string(x.Interval);
      if (x.Type == ProxyGroupType::LoadBalance)
      {
        group += ",algorithm=" +
                 std::string(x.Strategy == BalanceStrategy::RoundRobin ? "round-robin" : "pcc");
        if (x.Timeout > 0)
          group += ",max-timeout=" + std::to_string(x.Timeout);
      }
      if (x.Type == ProxyGroupType::URLTest)
      {
        if (x.Tolerance > 0)
          group += ",tolerance=" + std::to_string(x.Tolerance);
      }
      if (x.Type == ProxyGroupType::Fallback)
        group += ",max-timeout=" + std::to_string(x.Timeout);
    }

    ini.set("{NONAME}", x.Name + " = " + group); // insert order
  }

  if (ext.enable_rule_generator)
    rulesetToSurge(ini, ruleset_content_array, -4, ext.overwrite_original_rules, ext.managed_config_prefix);

  return ini.to_string();
}

static std::string formatSingBoxInterval(Integer interval)
{
  std::string result;
  if (interval >= 3600)
  {
    result += std::to_string(interval / 3600) + "h";
    interval %= 3600;
  }
  if (interval >= 60)
  {
    result += std::to_string(interval / 60) + "m";
    interval %= 60;
  }
  if (interval > 0)
    result += std::to_string(interval) + "s";
  return result;
}

static rapidjson::Value buildSingBoxTransport(const Proxy &proxy, rapidjson::MemoryPoolAllocator<> &allocator)
{
  rapidjson::Value transport(rapidjson::kObjectType);
  switch (hash_(proxy.TransferProtocol))
  {
  case "http"_hash:
  {
    if (!proxy.Host.empty())
      transport.AddMember("host", rapidjson::StringRef(proxy.Host.c_str()), allocator);
    [[fallthrough]];
  }
  case "ws"_hash:
  {
    transport.AddMember("type", rapidjson::StringRef(proxy.TransferProtocol.c_str()), allocator);
    if (proxy.Path.empty())
      transport.AddMember("path", "/", allocator);
    else
      transport.AddMember("path", rapidjson::StringRef(proxy.Path.c_str()), allocator);

    rapidjson::Value headers(rapidjson::kObjectType);
    if (!proxy.Host.empty())
      headers.AddMember("Host", rapidjson::StringRef(proxy.Host.c_str()), allocator);
    if (!proxy.Edge.empty())
      headers.AddMember("Edge", rapidjson::StringRef(proxy.Edge.c_str()), allocator);
    transport.AddMember("headers", headers, allocator);
    break;
  }
  case "grpc"_hash:
  {
    transport.AddMember("type", "grpc", allocator);
    if (!proxy.Path.empty())
      transport.AddMember("service_name", rapidjson::StringRef(proxy.Path.c_str()), allocator);
    break;
  }
  default:
    break;
  }
  return transport;
}

static void addSingBoxCommonMembers(rapidjson::Value &proxy, const Proxy &x,
                                    const rapidjson::GenericStringRef<rapidjson::Value::Ch> &type,
                                    rapidjson::MemoryPoolAllocator<> &allocator)
{
  proxy.AddMember("type", type, allocator);
  proxy.AddMember("tag", rapidjson::StringRef(x.Remark.c_str()), allocator);
  proxy.AddMember("server", rapidjson::StringRef(x.Hostname.c_str()), allocator);
  proxy.AddMember("server_port", x.Port, allocator);
}

static void addHeaders(rapidjson::Value &transport, const Proxy &x,
                       rapidjson::MemoryPoolAllocator<> &allocator)
{
  rapidjson::Value headers(rapidjson::kObjectType);
  if (!x.Host.empty())
    headers.AddMember("Host", rapidjson::StringRef(x.Host.c_str()), allocator);
  if (!x.Edge.empty())
    headers.AddMember("Edge", rapidjson::StringRef(x.Edge.c_str()), allocator);
  transport.AddMember("headers", headers, allocator);
}

static rapidjson::Value stringArrayToJsonArray(const std::string &array, const std::string &delimiter,
                                               rapidjson::MemoryPoolAllocator<> &allocator)
{
  rapidjson::Value result(rapidjson::kArrayType);
  string_array vArray = split(array, delimiter);
  for (const auto &x : vArray)
    result.PushBack(rapidjson::Value(trim(x).c_str(), allocator), allocator);
  return result;
}

static rapidjson::Value
vectorToJsonArray(const std::vector<std::string> &array, rapidjson::MemoryPoolAllocator<> &allocator)
{
  rapidjson::Value result(rapidjson::kArrayType);
  for (const auto &x : array)
    result.PushBack(rapidjson::Value(trim(x).c_str(), allocator), allocator);
  return result;
}

void proxyToSingBox(std::vector<Proxy> &nodes, rapidjson::Document &json,
                    std::vector<RulesetContent> &ruleset_content_array,
                    const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
  using namespace rapidjson_ext;
  rapidjson::Document::AllocatorType &allocator = json.GetAllocator();
  rapidjson::Value outbounds(rapidjson::kArrayType), route(rapidjson::kArrayType);
  std::vector<Proxy> nodelist;
  string_array remarks_list;
  std::string search = " Mbps";

  if (!ext.nodelist)
  {
    auto direct = buildObject(allocator, "type", "direct", "tag", "DIRECT");
    outbounds.PushBack(direct, allocator);
    auto reject = buildObject(allocator, "type", "block", "tag", "REJECT");
    outbounds.PushBack(reject, allocator);
    // auto dns = buildObject(allocator, "type", "dns", "tag", "dns-out");
    // outbounds.PushBack(dns, allocator);
  }

  for (Proxy &x : nodes)
  {
    // Filter out AnyTLS nodes for sing-box as they are not supported
    if (ext.filter_deprecated && x.Type == ProxyType::AnyTLS)
      continue;

    std::string type = getProxyTypeName(x.Type);
    if (ext.append_proxy_type)
      x.Remark = "[" + type + "] " + x.Remark;

    processRemark(x.Remark, remarks_list, false);

    tribool udp = ext.udp, tfo = ext.tfo, scv = ext.skip_cert_verify, xudp = ext.xudp;
    udp.define(x.UDP);
    xudp.define(x.XUDP);
    tfo.define(x.TCPFastOpen);
    scv.define(x.AllowInsecure);

    rapidjson::Value proxy(rapidjson::kObjectType);
    switch (x.Type)
    {
    case ProxyType::Shadowsocks:
    {
      addSingBoxCommonMembers(proxy, x, "shadowsocks", allocator);
      proxy.AddMember("method", rapidjson::StringRef(x.EncryptMethod.c_str()), allocator);
      proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
      if (!x.Plugin.empty() && !x.PluginOption.empty())
      {
        if (x.Plugin == "simple-obfs")
          x.Plugin = "obfs-local";
        if (x.Plugin != "obfs-local" && x.Plugin != "v2ray-plugin")
        {
          continue;
        }
        proxy.AddMember("plugin", rapidjson::StringRef(x.Plugin.c_str()), allocator);
        proxy.AddMember("plugin_opts", rapidjson::StringRef(x.PluginOption.c_str()), allocator);
      }
      break;
    }
    //            case ProxyType::ShadowsocksR: {
    //                addSingBoxCommonMembers(proxy, x, "shadowsocksr", allocator);
    //                proxy.AddMember("method", rapidjson::StringRef(x.EncryptMethod.c_str()), allocator);
    //                proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
    //                proxy.AddMember("protocol", rapidjson::StringRef(x.Protocol.c_str()), allocator);
    //                proxy.AddMember("protocol_param", rapidjson::StringRef(x.ProtocolParam.c_str()), allocator);
    //                proxy.AddMember("obfs", rapidjson::StringRef(x.OBFS.c_str()), allocator);
    //                proxy.AddMember("obfs_param", rapidjson::StringRef(x.OBFSParam.c_str()), allocator);
    //                break;
    //            }
    case ProxyType::VMess:
    {
      addSingBoxCommonMembers(proxy, x, "vmess", allocator);
      proxy.AddMember("uuid", rapidjson::StringRef(x.UserId.c_str()), allocator);
      proxy.AddMember("alter_id", x.AlterId, allocator);
      proxy.AddMember("security", rapidjson::StringRef(x.EncryptMethod.c_str()), allocator);

      auto transport = buildSingBoxTransport(x, allocator);
      if (!transport.ObjectEmpty())
        proxy.AddMember("transport", transport, allocator);
      break;
    }
    case ProxyType::VLESS:
    {
      addSingBoxCommonMembers(proxy, x, "vless", allocator);
      proxy.AddMember("uuid", rapidjson::StringRef(x.UserId.c_str()), allocator);
      if (xudp && udp)
        proxy.AddMember("packet_encoding", rapidjson::StringRef("xudp"), allocator);
      if (!x.Flow.empty())
        proxy.AddMember("flow", rapidjson::StringRef(x.Flow.c_str()), allocator);
      if (!x.PacketEncoding.empty())
      {
        proxy.AddMember("packet_encoding", rapidjson::StringRef(x.PacketEncoding.c_str()), allocator);
      }
      rapidjson::Value vlesstransport(rapidjson::kObjectType);
      rapidjson::Value vlessheaders(rapidjson::kObjectType);
      switch (hash_(x.TransferProtocol))
      {
      case "tcp"_hash:
        break;
      case "ws"_hash:
        if (x.Path.empty())
          vlesstransport.AddMember("path", "/", allocator);
        else
          vlesstransport.AddMember("path", rapidjson::StringRef(x.Path.c_str()), allocator);
        if (!x.Host.empty())
          vlessheaders.AddMember("Host", rapidjson::StringRef(x.Host.c_str()), allocator);
        if (!x.Edge.empty())
          vlessheaders.AddMember("Edge", rapidjson::StringRef(x.Edge.c_str()), allocator);
        vlesstransport.AddMember("type", rapidjson::StringRef("ws"), allocator);
        addHeaders(vlesstransport, x, allocator);
        proxy.AddMember("transport", vlesstransport, allocator);
        break;
      case "http"_hash:
        vlesstransport.AddMember("type", rapidjson::StringRef("http"), allocator);
        vlesstransport.AddMember("host", rapidjson::StringRef(x.Host.c_str()), allocator);
        vlesstransport.AddMember("method", rapidjson::StringRef("GET"), allocator);
        vlesstransport.AddMember("path", rapidjson::StringRef(x.Path.c_str()), allocator);
        addHeaders(vlesstransport, x, allocator);
        proxy.AddMember("transport", vlesstransport, allocator);
        break;
      case "h2"_hash:
        vlesstransport.AddMember("type", rapidjson::StringRef("httpupgrade"), allocator);
        vlesstransport.AddMember("host", rapidjson::StringRef(x.Host.c_str()), allocator);
        vlesstransport.AddMember("path", rapidjson::StringRef(x.Path.c_str()), allocator);
        proxy.AddMember("transport", vlesstransport, allocator);
        break;
      case "grpc"_hash:
        vlesstransport.AddMember("type", rapidjson::StringRef("grpc"), allocator);
        vlesstransport.AddMember("service_name", rapidjson::StringRef(x.GRPCServiceName.c_str()),
                                 allocator);
        proxy.AddMember("transport", vlesstransport, allocator);
        break;
      default:
        continue;
      }
      break;
    }
    case ProxyType::Trojan:
    {
      addSingBoxCommonMembers(proxy, x, "trojan", allocator);
      proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);

      auto transport = buildSingBoxTransport(x, allocator);
      if (!transport.ObjectEmpty())
        proxy.AddMember("transport", transport, allocator);
      break;
    }
    case ProxyType::WireGuard:
    {
      proxy.AddMember("type", "wireguard", allocator);
      proxy.AddMember("tag", rapidjson::Value(x.Remark.c_str(), allocator), allocator);
      proxy.AddMember("inet4_bind_address", rapidjson::Value(x.SelfIP.c_str(), allocator), allocator);
      rapidjson::Value addresses(rapidjson::kArrayType);
      addresses.PushBack(rapidjson::StringRef(x.SelfIP.append("/32").c_str()), allocator);
      //                if (!x.SelfIPv6.empty())
      //                    addresses.PushBack(rapidjson::StringRef(x.SelfIPv6.c_str()), allocator);
      proxy.AddMember("local_address", addresses, allocator);
      if (!x.SelfIPv6.empty())
        proxy.AddMember("inet6_bind_address", rapidjson::StringRef(x.SelfIPv6.c_str()), allocator);
      proxy.AddMember("private_key", rapidjson::StringRef(x.PrivateKey.c_str()), allocator);
      rapidjson::Value peer(rapidjson::kObjectType);
      peer.AddMember("server", rapidjson::StringRef(x.Hostname.c_str()), allocator);
      peer.AddMember("server_port", x.Port, allocator);
      peer.AddMember("public_key", rapidjson::StringRef(x.PublicKey.c_str()), allocator);
      if (!x.PreSharedKey.empty())
        peer.AddMember("pre_shared_key", rapidjson::StringRef(x.PreSharedKey.c_str()), allocator);

      if (!x.AllowedIPs.empty())
      {
        auto allowed_ips = stringArrayToJsonArray(x.AllowedIPs, ",", allocator);
        peer.AddMember("allowed_ips", allowed_ips, allocator);
      }

      if (!x.ClientId.empty())
      {
        auto reserved = stringArrayToJsonArray(x.ClientId, ",", allocator);
        peer.AddMember("reserved", reserved, allocator);
      }
      if (!x.Password.empty())
      {
        proxy.AddMember("pre_shared_key", rapidjson::StringRef(x.Password.c_str()), allocator);
      }
      rapidjson::Value peers(rapidjson::kArrayType);
      peers.PushBack(peer, allocator);
      proxy.AddMember("peers", peers, allocator);
      proxy.AddMember("mtu", x.Mtu, allocator);
      break;
    }
    case ProxyType::HTTP:
    case ProxyType::HTTPS:
    {
      addSingBoxCommonMembers(proxy, x, "http", allocator);
      proxy.AddMember("username", rapidjson::StringRef(x.Username.c_str()), allocator);
      proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
      break;
    }
    case ProxyType::SOCKS5:
    {
      addSingBoxCommonMembers(proxy, x, "socks", allocator);
      proxy.AddMember("version", "5", allocator);
      proxy.AddMember("username", rapidjson::StringRef(x.Username.c_str()), allocator);
      proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
      break;
    }
    case ProxyType::Hysteria:
    {
      addSingBoxCommonMembers(proxy, x, "hysteria", allocator);
      proxy.AddMember("auth_str", rapidjson::StringRef(x.Auth.c_str()), allocator);
      if (isNumeric(x.UpMbps))
      {
        proxy.AddMember("up_mbps", std::stoi(x.UpMbps), allocator);
      }
      else
      {
        size_t pos = x.UpMbps.find(search);
        if (pos != std::string::npos)
        {
          x.UpMbps.replace(pos, search.length(), "");
        }
        proxy.AddMember("up_mbps", std::stoi(x.UpMbps), allocator);
      }
      if (isNumeric(x.DownMbps))
      {
        proxy.AddMember("down_mbps", std::stoi(x.DownMbps), allocator);
      }
      else
      {
        size_t pos = x.DownMbps.find(search);
        if (pos != std::string::npos)
        {
          x.DownMbps.replace(pos, search.length(), "");
        }
        proxy.AddMember("down_mbps", std::stoi(x.DownMbps), allocator);
      }
      if (!x.TLSSecure)
      {
        rapidjson::Value tls(rapidjson::kObjectType);
        tls.AddMember("enabled", true, allocator);
        if (!x.Alpn.empty())
        {
          auto alpns = stringArrayToJsonArray(x.Alpn, ",", allocator);
          tls.AddMember("alpn", alpns, allocator);
        }
        if (!x.ServerName.empty())
        {
          tls.AddMember("server_name", rapidjson::StringRef(x.ServerName.c_str()), allocator);
        }
        tls.AddMember("insecure", buildBooleanValue(scv), allocator);
        proxy.AddMember("tls", tls, allocator);
      }
      if (!x.FakeType.empty())
        proxy.AddMember("network", rapidjson::StringRef(x.FakeType.c_str()), allocator);
      if (!x.OBFSParam.empty())
        proxy.AddMember("obfs", rapidjson::StringRef(x.OBFSParam.c_str()), allocator);
      break;
    }
    case ProxyType::Hysteria2:
    {
      addSingBoxCommonMembers(proxy, x, "hysteria2", allocator);
      
      // Handle port range for SingBox
      if (!x.Ports.empty()) {
        // Convert port range format from "50000-60000" to "50000:60000" for SingBox
        std::string singboxPorts = x.Ports;
        std::replace(singboxPorts.begin(), singboxPorts.end(), '-', ':');
        proxy.AddMember("server_ports", rapidjson::Value(singboxPorts.c_str(), allocator), allocator);
        // Remove the server_port field when server_ports is used
        proxy.RemoveMember("server_port");
      }
      
      proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
      if (!x.TLSSecure)
      {
        rapidjson::Value tls(rapidjson::kObjectType);
        tls.AddMember("enabled", true, allocator);
        if (!x.ServerName.empty())
          tls.AddMember("server_name", rapidjson::StringRef(x.ServerName.c_str()), allocator);
        if (!x.Alpn.empty())
        {
          auto alpns = stringArrayToJsonArray(x.Alpn, ",", allocator);
          tls.AddMember("alpn", alpns, allocator);
        }
        if (!x.PublicKey.empty())
        {
          tls.AddMember("certificate", rapidjson::StringRef(x.PublicKey.c_str()), allocator);
        }
        tls.AddMember("insecure", buildBooleanValue(scv), allocator);
        proxy.AddMember("tls", tls, allocator);
      }
      if (!x.UpMbps.empty())
      {
        if (!isNumeric(x.UpMbps))
        {
          size_t pos = x.UpMbps.find(search);
          if (pos != std::string::npos)
          {
            x.UpMbps.replace(pos, search.length(), "");
          }
        }
        proxy.AddMember("up_mbps", std::stoi(x.UpMbps), allocator);
      }
      if (!x.DownMbps.empty())
      {
        if (!isNumeric(x.DownMbps))
        {
          size_t pos = x.DownMbps.find(search);
          if (pos != std::string::npos)
          {
            x.DownMbps.replace(pos, search.length(), "");
          }
        }
        proxy.AddMember("down_mbps", std::stoi(x.DownMbps), allocator);
      }
      if (!x.OBFSParam.empty())
      {
        rapidjson::Value obfs(rapidjson::kObjectType);
        obfs.AddMember("type", rapidjson::StringRef(x.OBFSParam.c_str()), allocator);
        if (!x.OBFSPassword.empty())
        {
          obfs.AddMember("password", rapidjson::StringRef(x.OBFSPassword.c_str()), allocator);
        }
        proxy.AddMember("obfs", obfs, allocator);
      }
      break;
    }
    case ProxyType::TUIC:
    {
      addSingBoxCommonMembers(proxy, x, "tuic", allocator);
      proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
      proxy.AddMember("uuid", rapidjson::StringRef(x.UserId.c_str()), allocator);
      if (!x.TLSSecure && !x.Alpn.empty())
      {
        rapidjson::Value tls(rapidjson::kObjectType);
        tls.AddMember("enabled", true, allocator);
        if (!scv.is_undef())
        {
          tls.AddMember("insecure", buildBooleanValue(scv), allocator);
        }
        if (!x.ServerName.empty())
          tls.AddMember("server_name", rapidjson::StringRef(x.ServerName.c_str()), allocator);
        if (!x.Alpn.empty())
        {
          auto alpns = stringArrayToJsonArray(x.Alpn, ",", allocator);
          tls.AddMember("alpn", alpns, allocator);
        }
        if (!x.DisableSni.is_undef())
        {
          tls.AddMember("disable_sni", buildBooleanValue(x.DisableSni), allocator);
        }
        proxy.AddMember("tls", tls, allocator);
      }
      if (!x.CongestionControl.empty())
      {
        proxy.AddMember("congestion_control", rapidjson::StringRef(x.CongestionControl.c_str()),
                        allocator);
      }
      if (!x.UdpRelayMode.empty())
      {
        proxy.AddMember("udp_relay_mode", rapidjson::StringRef(x.UdpRelayMode.c_str()), allocator);
      }
      if (!x.ReduceRtt.is_undef())
      {
        proxy.AddMember("zero_rtt_handshake", buildBooleanValue(x.ReduceRtt), allocator);
      }
      break;
    }
    case ProxyType::AnyTLS:
    {
      addSingBoxCommonMembers(proxy, x, "anytls", allocator);
      proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
      rapidjson::Value tls(rapidjson::kObjectType);
      tls.AddMember("enabled", true, allocator);
      if (!scv.is_undef())
      {
        tls.AddMember("insecure", buildBooleanValue(scv), allocator);
      }
      if (!x.SNI.empty())
        tls.AddMember("server_name", rapidjson::StringRef(x.SNI.c_str()), allocator);
      if (!x.AlpnList.empty())
      {
        auto alpns = vectorToJsonArray(x.AlpnList, allocator);
        tls.AddMember("alpn", alpns, allocator);
      }
      if (!x.Fingerprint.empty())
      {
        rapidjson::Value utls(rapidjson::kObjectType);
        utls.AddMember("enabled", true, allocator);
        utls.AddMember("fingerprint", rapidjson::StringRef(x.Fingerprint.c_str()), allocator);
        tls.AddMember("utls", utls, allocator);
      }
      proxy.AddMember("tls", tls, allocator);
      break;
    }
    default:
      continue;
    }
    if (x.TLSSecure)
    {
      rapidjson::Value tls(rapidjson::kObjectType);
      tls.AddMember("enabled", true, allocator);
      if (!x.ServerName.empty())
        tls.AddMember("server_name", rapidjson::StringRef(x.ServerName.c_str()), allocator);
      if (!x.AlpnList.empty())
      {
        auto alpns = vectorToJsonArray(x.AlpnList, allocator);
        tls.AddMember("alpn", alpns, allocator);
      }
      else if (!x.Alpn.empty())
      {
        auto alpns = stringArrayToJsonArray(x.Alpn, ",", allocator);
        tls.AddMember("alpn", alpns, allocator);
      }
      tls.AddMember("insecure", buildBooleanValue(scv), allocator);
      if (x.Type == ProxyType::VLESS)
      {
        rapidjson::Value reality(rapidjson::kObjectType);
        if (!x.PublicKey.empty() || !x.ShortId.empty())
        {
          rapidjson::Value utls(rapidjson::kObjectType);
          utls.AddMember("enabled", true, allocator);
          utls.AddMember("fingerprint", rapidjson::StringRef("chrome"), allocator);
          tls.AddMember("utls", utls, allocator);
          reality.AddMember("enabled", true, allocator);
          if (!x.PublicKey.empty())
          {
            reality.AddMember("public_key", rapidjson::StringRef(x.PublicKey.c_str()), allocator);
          }
          //                    auto shortIds = stringArrayToJsonArray(x.ShortId, ",", allocator);
          if (!x.ShortId.empty())
          {
            reality.AddMember("short_id", rapidjson::StringRef(x.ShortId.c_str()), allocator);
          }
          else
          {
            reality.AddMember("short_id", rapidjson::StringRef(""), allocator);
          }
          tls.AddMember("reality", reality, allocator);
        }
      }
      proxy.AddMember("tls", tls, allocator);
    }
    if (!udp.is_undef() && !udp && x.Type != ProxyType::AnyTLS)
    {
      proxy.AddMember("network", "tcp", allocator);
    }
    if (!tfo.is_undef())
    {
      proxy.AddMember("tcp_fast_open", buildBooleanValue(tfo), allocator);
    }
    nodelist.push_back(x);
    remarks_list.emplace_back(x.Remark);
    outbounds.PushBack(proxy, allocator);
  }

  if (ext.nodelist)
  {
    json | AddMemberOrReplace("outbounds", outbounds, allocator);
    return;
  }

  for (const ProxyGroupConfig &x : extra_proxy_group)
  {
    string_array filtered_nodelist;
    std::string type;
    switch (x.Type)
    {
    case ProxyGroupType::Select:
    {
      type = "selector";
      break;
    }
    case ProxyGroupType::URLTest:
    case ProxyGroupType::Fallback:
    case ProxyGroupType::LoadBalance:
    {
      type = "urltest";
      break;
    }
    default:
      continue;
    }
    for (const auto &y : x.Proxies)
      groupGenerate(y, nodelist, filtered_nodelist, true, ext);

    if (filtered_nodelist.empty())
      filtered_nodelist.emplace_back("DIRECT");

    rapidjson::Value group(rapidjson::kObjectType);

    group.AddMember("type", rapidjson::Value(type.c_str(), allocator), allocator);
    group.AddMember("tag", rapidjson::Value(x.Name.c_str(), allocator), allocator);

    rapidjson::Value group_outbounds(rapidjson::kArrayType);
    for (const std::string &y : filtered_nodelist)
    {
      group_outbounds.PushBack(rapidjson::Value(y.c_str(), allocator), allocator);
    }
    group.AddMember("outbounds", group_outbounds, allocator);

    if (x.Type == ProxyGroupType::URLTest)
    {
      group.AddMember("url", rapidjson::Value(x.Url.c_str(), allocator), allocator);
      group.AddMember("interval", rapidjson::Value(formatSingBoxInterval(x.Interval).c_str(), allocator),
                      allocator);
      if (x.Tolerance > 0)
        group.AddMember("tolerance", x.Tolerance, allocator);
    }
    outbounds.PushBack(group, allocator);
  }

  if (global.singBoxAddClashModes)
  {
    auto global_group = rapidjson::Value(rapidjson::kObjectType);
    global_group.AddMember("type", "selector", allocator);
    global_group.AddMember("tag", "GLOBAL", allocator);
    global_group.AddMember("outbounds", rapidjson::Value(rapidjson::kArrayType), allocator);
    global_group["outbounds"].PushBack("DIRECT", allocator);
    for (auto &x : remarks_list)
    {
      global_group["outbounds"].PushBack(rapidjson::Value(x.c_str(), allocator), allocator);
    }
    outbounds.PushBack(global_group, allocator);
  }

  json | AddMemberOrReplace("outbounds", outbounds, allocator);
}

std::string proxyToSingBox(std::vector<Proxy> &nodes, const std::string &base_conf,
                           std::vector<RulesetContent> &ruleset_content_array,
                           const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
  using namespace rapidjson_ext;
  rapidjson::Document json;

  if (!ext.nodelist)
  {
    json.Parse(base_conf.data());
    if (json.HasParseError())
    {
      writeLog(0, "sing-box base loader failed with error: " + std::string(rapidjson::GetParseError_En(json.GetParseError())), LOG_LEVEL_ERROR);
      return "";
    }
  }
  else
  {
    json.SetObject();
  }

  proxyToSingBox(nodes, json, ruleset_content_array, extra_proxy_group, ext);

  if (ext.nodelist || !ext.enable_rule_generator)
    return json | SerializeObject();

  rulesetToSingBox(json, ruleset_content_array, ext.overwrite_original_rules);

  return json | SerializeObject();
}

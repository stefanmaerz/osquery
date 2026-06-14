/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <netinet/in.h>
#include <resolv.h>

#if defined(__linux__)
#include <fstream>
#include <sstream>
#include <limits.h>
#include <unistd.h>
#endif

#include <string>
#include <vector>

#include <boost/asio/ip/address.hpp>

#include <osquery/core/core.h>
#include <osquery/core/tables.h>
#include <osquery/logger/logger.h>
#include <osquery/tables/networking/posix/utils.h>
#include <osquery/worker/ipc/platform_table_container_ipc.h>
#include <osquery/worker/logging/glog/glog_logger.h>

namespace osquery {
namespace tables {

// RAII Guard to ensure thread-safe resolver state initialization and cleanup
struct ResStateGuard {
  struct __res_state res = {};
  bool valid = false;

  ResStateGuard() {
    valid = (res_ninit(&res) == 0);
  }

  ~ResStateGuard() {
    if (valid) {
#if defined(__linux__)
      res_nclose(&res);
#else
      // macOS and BSD use res_ndestroy to correctly free res_ninit allocations
      res_ndestroy(&res);
#endif
    }
  }
};

#if defined(__linux__)
// Verify if systemd-resolved is actively managing DNS by checking if 
// /etc/resolv.conf is a symlink pointing to the systemd stub or runtime file.
bool isActiveSystemdResolved() {
  char buf[PATH_MAX];
  ssize_t len = readlink("/etc/resolv.conf", buf, sizeof(buf) - 1);
  if (len != -1) {
    buf[len] = '\0';
    std::string target(buf);
    return target.find("systemd/resolve") != std::string::npos;
  }
  return false;
}
#endif

QueryData genDNSResolversImpl(QueryContext& context, Logger& logger) {
  // TODO: Thread logger through to replace global LOG() calls.
  // The worker logging interface should ideally replace this macro usage.
  (void)logger; 
  QueryData results;

#if defined(__linux__)
  // systemd-resolved does not expose upstream forwarders through libresolv.
  // We intentionally parse the generated state file rather than querying D-Bus
  // to avoid IPC blocking, but only if the system is actively symlinked to it.
  
  if (isActiveSystemdResolved()) {
    std::ifstream systemd_resolv("/run/systemd/resolve/resolv.conf");
    
    if (systemd_resolv.is_open()) {
      std::string line;
      size_t ns_id = 0;
      size_t search_id = 0;

      while (std::getline(systemd_resolv, line)) {
        auto comment_pos = line.find('#');
        if (comment_pos != std::string::npos) {
          line = line.substr(0, comment_pos);
        }

        if (line.empty()) {
          continue;
        }

        std::istringstream iss(line);
        std::string directive;
        iss >> directive;

        if (directive == "nameserver") {
          std::string addr;
          if (iss >> addr) {
            boost::system::error_code ec;
            auto ip = boost::asio::ip::make_address(addr, ec);
            if (ec) {
              LOG(WARNING) << "dns_resolvers: skipping invalid IP address format: " << addr;
              continue;
            }

            Row r;
            r["id"] = INTEGER(ns_id++);
            r["type"] = "nameserver";
            r["address"] = addr;
            
            // Note: IPv4-mapped IPv6 addresses (::ffff:1.2.3.4) will report as 128 here,
            // which is technically correct structurally, though rare in resolv.conf.
            r["netmask"] = ip.is_v6() ? "128" : "32";
            r["options"] = BIGINT(0); 
            r["pid_with_namespace"] = "0";
            results.push_back(r);
          }
        } else if (directive == "search") {
          std::string domain;
          while (iss >> domain) {
            if (domain.size() > 253) {
              LOG(WARNING) << "dns_resolvers: skipping oversized search domain: " << domain;
              continue;
            }

            Row r;
            r["id"] = INTEGER(search_id++);
            r["type"] = "search";
            r["address"] = domain;
            r["options"] = BIGINT(0);
            r["pid_with_namespace"] = "0";
            results.push_back(r);
          }
        }
      }

      if (systemd_resolv.bad()) {
        LOG(WARNING) << "dns_resolvers: I/O error reading systemd resolver config";
      }

      // If systemd is actively symlinked, we consider its state authoritative 
      // even if it yielded no upstream nameservers. Falling through to libc
      // would only return the 127.0.0.53 stub, which provides no added value.
      return results;
    }
  }
#endif

  // FALLBACK / MACOS / NON-SYSTEMD: Use standard thread-safe struct states.
  ResStateGuard res_guard;
  if (!res_guard.valid) {
    return {};
  }

  struct __res_state& rr = res_guard.res;
  unsigned long options_mask = rr.options;
  
  if (rr.nscount > 0) {
    for (size_t i = 0; i < static_cast<size_t>(rr.nscount); i++) {
      Row r;
      r["id"] = INTEGER(i);
      r["type"] = "nameserver";

#if defined(__linux__) && defined(__GLIBC__)
      // glibc stores IPv6 resolver addresses in _u._ext.nsaddrs.
      // When null, nsaddr_list contains the IPv4 resolver entry.
      if (rr._u._ext.nsaddrs[i] != nullptr) {
        r["address"] = ipAsString((const struct sockaddr*)rr._u._ext.nsaddrs[i]);
        if (rr._u._ext.nsaddrs[i]->sin6_family == AF_INET6) {
          r["netmask"] = "128";
        } else {
          r["netmask"] = "32";
        }
      } else {
        r["address"] = ipAsString((const struct sockaddr*)&rr.nsaddr_list[i]);
        r["netmask"] = "32";
      }
#else
      r["address"] = ipAsString((const struct sockaddr*)&rr.nsaddr_list[i]);
      r["netmask"] = "32";
#endif

      r["options"] = BIGINT(options_mask);
      r["pid_with_namespace"] = "0";
      results.push_back(r);
    }
  }

  if (rr.nsort > 0) {
    for (size_t i = 0; i < static_cast<size_t>(rr.nsort); i++) {
      Row r;
      r["id"] = INTEGER(i);
      r["type"] = "sortlist";
      r["address"] =
          ipAsString((const struct sockaddr*)&rr.sort_list[i].addr);
      r["netmask"] = INTEGER(rr.sort_list[i].mask);
      r["options"] = BIGINT(options_mask);
      r["pid_with_namespace"] = "0";
      results.push_back(r);
    }
  }

  for (size_t i = 0; i < MAXDNSRCH; i++) {
    if (rr.dnsrch[i] != nullptr) {
      Row r;
      r["id"] = INTEGER(i);
      r["type"] = "search";
      r["address"] = std::string(rr.dnsrch[i]);
      r["options"] = BIGINT(options_mask);
      r["pid_with_namespace"] = "0";
      results.push_back(r);
    }
  }

  return results;
}

QueryData genDNSResolvers(QueryContext& context) {
  if (hasNamespaceConstraint(context)) {
    return generateInNamespace(context, "dns_resolvers", genDNSResolversImpl);
  } else {
    GLOGLogger logger;
    return genDNSResolversImpl(context, logger);
  }
}

} // namespace tables
} // namespace osquery
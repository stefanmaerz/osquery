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

#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <osquery/core/core.h>
#include <osquery/core/tables.h>
#include <osquery/logger/logger.h>
#include <osquery/tables/networking/posix/utils.h>
#include <osquery/worker/ipc/platform_table_container_ipc.h>
#include <osquery/worker/logging/glog/glog_logger.h>

namespace osquery {
namespace tables {

// Helper function to tokenize configuration lines safely
std::vector<std::string> splitResolvLine(const std::string& s) {
  std::vector<std::string> tokens;
  std::string token;
  std::istringstream tokenStream(s);
  while (tokenStream >> token) {
    tokens.push_back(token);
  }
  return tokens;
}

QueryData genDNSResolversImpl(QueryContext& context, Logger& logger) {
  QueryData results;

  // 1. Try systemd-resolved's upstream file first to grab true IPv6 configurations
  std::ifstream systemd_resolv("/run/systemd/resolve/resolv.conf");
  if (systemd_resolv.is_open()) {
    std::string line;
    size_t ns_id = 0;
    size_t search_id = 0;

    while (std::getline(systemd_resolv, line)) {
      if (line.empty() || line[0] == '#') {
        continue;
      }

      auto tokens = splitResolvLine(line);
      if (tokens.empty()) {
        continue;
      }

      if (tokens[0] == "nameserver" && tokens.size() > 1) {
        Row r;
        r["id"] = INTEGER(ns_id++);
        r["type"] = "nameserver";
        r["address"] = tokens[1];
        
        // Check for IPv6 notation to apply appropriate netmask
        if (tokens[1].find(':') != std::string::npos) {
          r["netmask"] = "128";
        } else {
          r["netmask"] = "32";
        }
        r["options"] = BIGINT(0); 
        r["pid_with_namespace"] = "0";
        results.push_back(r);
      } else if (tokens[0] == "search") {
        for (size_t i = 1; i < tokens.size(); ++i) {
          Row r;
          r["id"] = INTEGER(search_id++);
          r["type"] = "search";
          r["address"] = tokens[i];
          r["options"] = BIGINT(0);
          r["pid_with_namespace"] = "0";
          results.push_back(r);
        }
      }
    }
    
    // If we successfully found configuration data here, return it directly
    if (!results.empty()) {
      return results;
    }
  }

  // 2. FALLBACK: Standard POSIX / libresolv implementation (for non-systemd environments)
  if (res_init() == -1) {
    return {};
  }

  struct __res_state& rr = _res;
  
  if (rr.nscount > 0) {
    for (size_t i = 0; i < static_cast<size_t>(rr.nscount); i++) {
      Row r;
      r["id"] = INTEGER(i);
      r["type"] = "nameserver";

      // Safely fetch IPv6 mappings from the extended union structural array if populated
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

      r["options"] = BIGINT(rr.options);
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
      r["options"] = BIGINT(rr.options);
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
      r["options"] = BIGINT(rr.options);
      r["pid_with_namespace"] = "0";
      results.push_back(r);
    }
  }

  res_close();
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
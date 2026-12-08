import Foundation

func testGPLoginXML() {
    R.enter("GPLoginXML")

    // Real PAN-OS 11.x gateway login response: the <argument> order is the one
    // PAN-OS sends (and the one OpenConnect documents).
    let xml = """
    <?xml version="1.0" encoding="UTF-8" ?>
    <jnlp>
      <application-desc>
        <argument></argument>
        <argument>0123456789abcdef0123456789abcdef</argument>
        <argument>0123456789abcdef0123456789abcdef01234567</argument>
        <argument>GP_GATEWAY-N</argument>
        <argument>alice@example.com</argument>
        <argument>LDAP_Auth_Shared</argument>
        <argument>vsys1</argument>
        <argument>example.edu</argument>
        <argument></argument>
        <argument></argument>
        <argument></argument>
        <argument></argument>
        <argument>tunnel</argument>
        <argument>-1</argument>
        <argument>4100</argument>
        <argument></argument>
        <argument>empty</argument>
        <argument>empty</argument>
        <argument></argument>
        <argument>4</argument>
        <argument></argument>
      </application-desc>
    </jnlp>
    """
    let p = GPLoginXML.parse(xml)
    R.assertEqual(p.authcookie,           "0123456789abcdef0123456789abcdef", "authcookie arg[1]")
    R.assertEqual(p.portal,               "GP_GATEWAY-N",                   "portal arg[3]")
    R.assertEqual(p.username,             "alice@example.com",              "username arg[4]")
    R.assertEqual(p.domain,               "example.edu",                    "domain arg[7]")
    R.assertEqual(p.preferredIP,          "",                               "preferred-ip arg[15]")
    R.assertEqual(p.portalUserAuthCookie, "",                               "portal-userauthcookie arg[16]")
    R.assertEqual(p.preloginCookie,       "",                               "portal-prelogonuserauthcookie arg[17]")
    R.assertTrue(p.errorMessage == nil,                                     "no error on success")

    // Error response shape — should surface in errorMessage, not as a parse failure.
    let errXML = """
    <?xml version="1.0"?>
    <response status="error">
      <msg>Invalid username or password.</msg>
    </response>
    """
    let pe = GPLoginXML.parse(errXML)
    R.assertEqual(pe.errorMessage, "Invalid username or password.", "error msg surfaced")
    R.assertEqual(pe.authcookie, "", "no authcookie on error")
}

func testGPGetConfigXML() throws {
    R.enter("GPGetConfigXML")

    let xml = """
    <response>
      <ip-address>10.20.30.40</ip-address>
      <netmask>255.255.255.0</netmask>
      <mtu>1400</mtu>
      <gw-address>10.20.30.1</gw-address>
      <dns>
        <member>10.20.30.5</member>
        <member>10.20.30.6</member>
      </dns>
      <dns-suffix>
        <member>corp.example.com</member>
      </dns-suffix>
      <access-routes>
        <member>10.0.0.0/8</member>
        <member>172.16.0.0/12</member>
      </access-routes>
      <exclude-access-routes>
        <member>192.168.0.0/16</member>
      </exclude-access-routes>
    </response>
    """
    let cfg = try GPGetConfigXML.parse(xml)
    R.assertEqual(cfg.ipAddress, "10.20.30.40", "ip-address")
    R.assertEqual(cfg.netmask,   "255.255.255.0", "netmask")
    R.assertEqual(cfg.gateway,   "10.20.30.1", "gw-address")
    R.assertEqual(cfg.mtu,       1400,         "mtu")
    R.assertEqual(cfg.dnsServers, ["10.20.30.5", "10.20.30.6"], "dns members")
    R.assertEqual(cfg.searchDomains, ["corp.example.com"], "dns suffix")
    R.assertEqual(cfg.splitIncludes, ["10.0.0.0/8", "172.16.0.0/12"], "access-routes")
    R.assertEqual(cfg.splitExcludes, ["192.168.0.0/16"], "exclude-access-routes")
}

func testGPGetConfigXMLMissingIP() {
    R.enter("GPGetConfigXML missing IP")
    let xml = "<response><netmask>255.255.255.0</netmask></response>"
    do {
        _ = try GPGetConfigXML.parse(xml)
        R.assertTrue(false, "should have thrown for missing ip-address")
    } catch {
        R.assertTrue(true, "throws on missing ip-address")
    }
}

func testGPGetConfigXMLError() {
    R.enter("GPGetConfigXML error")

    let errorXML = """
    <response status="error">
      <error>Assign private IP address failed</error>
    </response>
    """
    do {
        _ = try GPGetConfigXML.parse(errorXML)
        R.assertTrue(false, "should have thrown for an error response")
    } catch {
        R.assertTrue(error.localizedDescription.contains("Assign private IP address failed"),
                     "surfaces the gateway <error>")
    }

    do {
        _ = try GPGetConfigXML.parse("errors getting SSL/VPN config")
        R.assertTrue(false, "should have thrown for the literal error body")
    } catch {
        R.assertTrue(error.localizedDescription.contains("rejected the session"),
                     "explains a rejected getconfig")
    }
}

func testGPGetConfigFields() {
    R.enter("GP getconfig fields")

    let s = GPSession(
        user: "alice@example.com",
        authcookie: "0123456789abcdef0123456789abcdef",
        portal: "GP_GATEWAY-N",
        domain: "example.edu",
        preloginCookie: "",
        portalUserAuthCookie: "",
        preferredIP: ""
    )
    let f = GPAuthClient.getConfigFields(for: s, computer: "Test-Mac")
    R.assertEqual(f["client-type"], "1", "client-type")
    R.assertEqual(f["protocol-version"], "p1", "protocol-version")
    R.assertEqual(f["internal"], "no", "internal")
    R.assertEqual(f["app-version"], "5.1.5-8", "app-version")
    R.assertEqual(f["hmac-algo"], "sha1,md5,sha256", "hmac-algo")
    R.assertEqual(f["enc-algo"], "aes-128-cbc,aes-256-cbc", "enc-algo")
    R.assertEqual(f["authcookie"], s.authcookie, "authcookie")
    R.assertEqual(f["portal"], s.portal, "portal")
    R.assertEqual(f["user"], s.user, "user")
    R.assertEqual(f["domain"], s.domain, "domain")
}

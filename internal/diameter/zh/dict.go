package zh

import (
	"fmt"
	"strings"

	"github.com/fiorix/go-diameter/v4/diam/dict"
)

// AppIDZh is the 3GPP Zh Diameter application ID (3GPP TS 29.109).
const AppIDZh = uint32(16777221)

// LoadDict registers the Zh application in the global dictionary.
//
// Command 303 needs its AVP rules here: go-diameter refuses to read a
// message whose command has none ("has no AVPs defined in the
// dictionary"), so without them no Zh MAR from a BSF could be decoded. The
// 3GPP AVPs are declared in this application too: AVPs of another
// application (SWx) are not found when decoding Zh, and a grouped
// SIP-Auth-Data-Item would not be decoded into its members.
func LoadDict() error {
	if err := dict.Default.Load(strings.NewReader(dictXML)); err != nil {
		return fmt.Errorf("zh: load dict: %w", err)
	}
	return nil
}

// dictXML follows the Bootstrapping-Request and -Answer of TS 29.109 §4.2
// steps 1 and 3; the AVPs are those of TS 29.229 §6.3 (SIP-*,
// Public-Identity, keys) and TS 29.109 §6.3 (GBA-UserSecSettings 400,
// GUSS-Timestamp 409).
const dictXML = `<?xml version="1.0" encoding="UTF-8"?>
<diameter>
  <application id="16777221" type="auth" name="Zh">
    <vendor id="10415" name="3GPP"/>

    <command code="303" short="MA" name="Multimedia-Auth">
      <request>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Vendor-Specific-Application-Id" required="true" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="Destination-Realm" required="true" max="1"/>
        <rule avp="Destination-Host" required="false" max="1"/>
        <rule avp="User-Name" required="false" max="1"/>
        <rule avp="Public-Identity" required="false" max="1"/>
        <rule avp="SIP-Auth-Data-Item" required="false" max="1"/>
        <rule avp="GUSS-Timestamp" required="false" max="1"/>
        <rule avp="Proxy-Info" required="false"/>
        <rule avp="Route-Record" required="false"/>
      </request>
      <answer>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Vendor-Specific-Application-Id" required="true" max="1"/>
        <rule avp="Result-Code" required="false" max="1"/>
        <rule avp="Experimental-Result" required="false" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="User-Name" required="false" max="1"/>
        <rule avp="Public-Identity" required="false" max="1"/>
        <rule avp="SIP-Number-Auth-Items" required="false" max="1"/>
        <rule avp="SIP-Auth-Data-Item" required="false" max="1"/>
        <rule avp="GBA-UserSecSettings" required="false" max="1"/>
        <rule avp="Proxy-Info" required="false"/>
        <rule avp="Route-Record" required="false"/>
      </answer>
    </command>

    <avp name="GBA-UserSecSettings" code="400" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="OctetString"/>
    </avp>
    <avp name="GUSS-Timestamp" code="409" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="Time"/>
    </avp>
    <avp name="Public-Identity" code="601" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="UTF8String"/>
    </avp>
    <avp name="SIP-Number-Auth-Items" code="607" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="Unsigned32"/>
    </avp>
    <avp name="SIP-Authentication-Scheme" code="608" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="UTF8String"/>
    </avp>
    <avp name="SIP-Authenticate" code="609" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="OctetString"/>
    </avp>
    <avp name="SIP-Authorization" code="610" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="OctetString"/>
    </avp>
    <avp name="SIP-Auth-Data-Item" code="612" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="Grouped">
        <rule avp="SIP-Item-Number" required="false" max="1"/>
        <rule avp="SIP-Authentication-Scheme" required="false" max="1"/>
        <rule avp="SIP-Authenticate" required="false" max="1"/>
        <rule avp="SIP-Authorization" required="false" max="1"/>
        <rule avp="Confidentiality-Key" required="false" max="1"/>
        <rule avp="Integrity-Key" required="false" max="1"/>
      </data>
    </avp>
    <avp name="SIP-Item-Number" code="613" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="Unsigned32"/>
    </avp>
    <avp name="Confidentiality-Key" code="625" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="OctetString"/>
    </avp>
    <avp name="Integrity-Key" code="626" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="OctetString"/>
    </avp>
  </application>
</diameter>`

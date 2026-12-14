package cx

import (
	"fmt"
	"strings"

	"github.com/fiorix/go-diameter/v4/diam/dict"
)

// LoadDict registers the Cx (IMS) application dictionary with the default
// Diameter dictionary parser. Must be called before starting the server.
func LoadDict() error {
	if err := dict.Default.Load(strings.NewReader(dictXML)); err != nil {
		return fmt.Errorf("cx: load dict: %w", err)
	}
	return nil
}

const dictXML = `<?xml version="1.0" encoding="UTF-8"?>
<diameter>
  <application id="16777216" type="auth" name="Cx">
    <vendor id="10415" name="3GPP"/>
    <command code="300" short="UA" name="User-Authorization">
      <request>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="Destination-Realm" required="true" max="1"/>
        <rule avp="User-Name" required="true" max="1"/>
        <rule avp="Public-Identity" required="true" max="1"/>
        <rule avp="Visited-Network-Identifier" required="true" max="1"/>
        <rule avp="User-Authorization-Type" required="false" max="1"/>
      </request>
      <answer>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Result-Code" required="false" max="1"/>
        <rule avp="Experimental-Result" required="false" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="Server-Name" required="false" max="1"/>
        <rule avp="Server-Capabilities" required="false" max="1"/>
      </answer>
    </command>
    <command code="301" short="SA" name="Server-Assignment">
      <request>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="Destination-Realm" required="true" max="1"/>
        <rule avp="User-Name" required="false" max="1"/>
        <rule avp="Public-Identity" required="false"/>
        <rule avp="Server-Name" required="true" max="1"/>
        <rule avp="Server-Assignment-Type" required="true" max="1"/>
        <rule avp="Supported-Features" required="false"/>
        <rule avp="SAR-Flags" required="false" max="1"/>
      </request>
      <answer>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Result-Code" required="false" max="1"/>
        <rule avp="Experimental-Result" required="false" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="User-Name" required="false" max="1"/>
        <rule avp="User-Data" required="false" max="1"/>
        <rule avp="Supported-Features" required="false"/>
      </answer>
    </command>
    <command code="302" short="LI" name="Location-Info">
      <request>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="Destination-Realm" required="true" max="1"/>
        <rule avp="Public-Identity" required="true" max="1"/>
        <rule avp="Originating-Request" required="false" max="1"/>
      </request>
      <answer>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Result-Code" required="false" max="1"/>
        <rule avp="Experimental-Result" required="false" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="Server-Name" required="false" max="1"/>
        <rule avp="Server-Capabilities" required="false" max="1"/>
      </answer>
    </command>
    <command code="303" short="MA" name="Multimedia-Authentication">
      <request>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="Destination-Realm" required="true" max="1"/>
        <rule avp="User-Name" required="true" max="1"/>
        <rule avp="Public-Identity" required="true" max="1"/>
        <rule avp="SIP-Number-Auth-Items" required="true" max="1"/>
        <rule avp="SIP-Auth-Data-Item" required="true" max="1"/>
      </request>
      <answer>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Result-Code" required="false" max="1"/>
        <rule avp="Experimental-Result" required="false" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="User-Name" required="false" max="1"/>
        <rule avp="Public-Identity" required="false" max="1"/>
        <rule avp="SIP-Number-Auth-Items" required="false" max="1"/>
        <rule avp="SIP-Auth-Data-Item" required="false"/>
      </answer>
    </command>
    <command code="304" short="RT" name="Registration-Termination">
      <request>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="Destination-Host" required="true" max="1"/>
        <rule avp="Destination-Realm" required="true" max="1"/>
        <rule avp="User-Name" required="true" max="1"/>
        <rule avp="Vendor-Specific-Application-Id" required="true" max="1"/>
        <rule avp="Public-Identity" required="false"/>
        <rule avp="Deregistration-Reason" required="true" max="1"/>
      </request>
      <answer>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Result-Code" required="false" max="1"/>
        <rule avp="Experimental-Result" required="false" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="Identity-with-Emergency-Registration" required="false"/>
      </answer>
    </command>
    <command code="305" short="PP" name="Push-Profile">
      <request>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="Destination-Host" required="true" max="1"/>
        <rule avp="Destination-Realm" required="true" max="1"/>
        <rule avp="User-Name" required="true" max="1"/>
        <rule avp="Vendor-Specific-Application-Id" required="true" max="1"/>
        <rule avp="User-Data" required="false" max="1"/>
      </request>
      <answer>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Result-Code" required="false" max="1"/>
        <rule avp="Experimental-Result" required="false" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
      </answer>
    </command>
    <avp name="Visited-Network-Identifier" code="600" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="OctetString"/>
    </avp>
    <avp name="Public-Identity" code="601" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="UTF8String"/>
    </avp>
    <avp name="Server-Name" code="602" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="UTF8String"/>
    </avp>
    <avp name="Server-Capabilities" code="603" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="Grouped">
        <rule avp="Mandatory-Capability" required="false"/>
        <rule avp="Optional-Capability" required="false"/>
        <rule avp="Server-Name" required="false"/>
      </data>
    </avp>
    <avp name="Mandatory-Capability" code="604" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="Unsigned32"/>
    </avp>
    <avp name="Optional-Capability" code="605" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="Unsigned32"/>
    </avp>
    <avp name="User-Data" code="606" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="OctetString"/>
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
    <avp name="SIP-Authentication-Context" code="611" must="V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="OctetString"/>
    </avp>
    <avp name="SIP-Auth-Data-Item" code="612" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="Grouped">
        <rule avp="SIP-Item-Number" required="false" max="1"/>
        <rule avp="SIP-Authentication-Scheme" required="false" max="1"/>
        <rule avp="SIP-Authenticate" required="false" max="1"/>
        <rule avp="SIP-Authorization" required="false" max="1"/>
        <rule avp="SIP-Authentication-Context" required="false" max="1"/>
        <rule avp="Confidentiality-Key" required="false" max="1"/>
        <rule avp="Integrity-Key" required="false" max="1"/>
      </data>
    </avp>
    <avp name="SIP-Item-Number" code="613" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="Unsigned32"/>
    </avp>
    <avp name="Server-Assignment-Type" code="614" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="Enumerated">
        <item code="0" name="NO_ASSIGNMENT"/>
        <item code="1" name="REGISTRATION"/>
        <item code="2" name="RE_REGISTRATION"/>
        <item code="3" name="UNREGISTERED_USER"/>
        <item code="4" name="TIMEOUT_DEREGISTRATION"/>
        <item code="5" name="USER_DEREGISTRATION"/>
        <item code="6" name="TIMEOUT_DEREGISTRATION_STORE_SERVER_NAME"/>
        <item code="7" name="USER_DEREGISTRATION_STORE_SERVER_NAME"/>
        <item code="8" name="ADMINISTRATIVE_DEREGISTRATION"/>
        <item code="9" name="AUTHENTICATION_FAILURE"/>
        <item code="10" name="AUTHENTICATION_TIMEOUT"/>
        <item code="11" name="DEREGISTRATION_TOO_MUCH_DATA"/>
      </data>
    </avp>
    <avp name="Deregistration-Reason" code="615" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="Grouped">
        <rule avp="Reason-Code" required="true" max="1"/>
        <rule avp="Reason-Info" required="false" max="1"/>
      </data>
    </avp>
    <avp name="Reason-Code" code="616" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="Enumerated">
        <item code="0" name="PERMANENT_TERMINATION"/>
        <item code="1" name="NEW_SERVER_ASSIGNED"/>
        <item code="2" name="SERVER_CHANGE"/>
        <item code="3" name="REMOVE_S-CSCF"/>
      </data>
    </avp>
    <avp name="Reason-Info" code="617" must="V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="UTF8String"/>
    </avp>
    <avp name="Confidentiality-Key" code="625" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="OctetString"/>
    </avp>
    <avp name="Integrity-Key" code="626" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="OctetString"/>
    </avp>
    <avp name="Originating-Request" code="633" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="Enumerated">
        <item code="0" name="ORIGINATING"/>
      </data>
    </avp>
    <avp name="Identity-with-Emergency-Registration" code="651" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="Grouped">
        <rule avp="User-Name" required="true" max="1"/>
        <rule avp="Public-Identity" required="true" max="1"/>
      </data>
    </avp>
    <avp name="User-Authorization-Type" code="623" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="Enumerated">
        <item code="0" name="REGISTRATION"/>
        <item code="1" name="DE_REGISTRATION"/>
        <item code="2" name="REGISTRATION_AND_CAPABILITIES"/>
      </data>
    </avp>
    <!-- TS 29.229 §6.3.63, table 6.3.1: V set, M not set -->
    <avp name="SAR-Flags" code="655" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="Unsigned32"/>
    </avp>
    <!-- IMS Restoration Procedures, TS 29.229 §6.3.44-6.3.52, §6.3.62,
         §6.3.70, §6.3.71; table 6.3.1: V set, M not set. -->
    <avp name="UAR-Flags" code="637" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="Unsigned32"/>
    </avp>
    <avp name="SCSCF-Restoration-Info" code="639" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="Grouped">
        <rule avp="User-Name" required="true" max="1"/>
        <rule avp="Restoration-Info" required="true" min="1"/>
        <rule avp="Registration-Time-Out" required="false" max="1"/>
        <rule avp="SIP-Authentication-Scheme" required="false" max="1"/>
      </data>
    </avp>
    <avp name="Path" code="640" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="OctetString"/>
    </avp>
    <avp name="Contact" code="641" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="OctetString"/>
    </avp>
    <avp name="Subscription-Info" code="642" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="Grouped">
        <rule avp="Call-ID-SIP-Header" required="true" max="1"/>
        <rule avp="From-SIP-Header" required="true" max="1"/>
        <rule avp="To-SIP-Header" required="true" max="1"/>
        <rule avp="Record-Route" required="true" max="1"/>
        <rule avp="Contact" required="true" max="1"/>
      </data>
    </avp>
    <avp name="Call-ID-SIP-Header" code="643" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="OctetString"/>
    </avp>
    <avp name="From-SIP-Header" code="644" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="OctetString"/>
    </avp>
    <avp name="To-SIP-Header" code="645" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="OctetString"/>
    </avp>
    <avp name="Record-Route" code="646" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="OctetString"/>
    </avp>
    <avp name="Associated-Registered-Identities" code="647" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="Grouped">
        <rule avp="User-Name" required="false"/>
      </data>
    </avp>
    <avp name="Multiple-Registration-Indication" code="648" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="Enumerated">
        <item code="0" name="NOT_MULTIPLE_REGISTRATION"/>
        <item code="1" name="MULTIPLE_REGISTRATION"/>
      </data>
    </avp>
    <avp name="Restoration-Info" code="649" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="Grouped">
        <rule avp="Path" required="true" max="1"/>
        <rule avp="Contact" required="true" max="1"/>
        <rule avp="Initial-CSeq-Sequence-Number" required="false" max="1"/>
        <rule avp="Call-ID-SIP-Header" required="false" max="1"/>
        <rule avp="Subscription-Info" required="false" max="1"/>
        <rule avp="P-CSCF-Subscription-Info" required="false" max="1"/>
      </data>
    </avp>
    <avp name="Initial-CSeq-Sequence-Number" code="654" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="Unsigned32"/>
    </avp>
    <avp name="P-CSCF-Subscription-Info" code="660" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="Grouped">
        <rule avp="Call-ID-SIP-Header" required="true" max="1"/>
        <rule avp="From-SIP-Header" required="true" max="1"/>
        <rule avp="To-SIP-Header" required="true" max="1"/>
        <rule avp="Contact" required="true" max="1"/>
      </data>
    </avp>
    <avp name="Registration-Time-Out" code="661" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="Time"/>
    </avp>
    <!-- TS 29.229 §6.3.29-6.3.31 -->
    <avp name="Supported-Features" code="628" must="V" may="M" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="Grouped">
        <rule avp="Vendor-Id" required="true" max="1"/>
        <rule avp="Feature-List-ID" required="true" max="1"/>
        <rule avp="Feature-List" required="true" max="1"/>
      </data>
    </avp>
    <avp name="Feature-List-ID" code="629" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="Unsigned32"/>
    </avp>
    <avp name="Feature-List" code="630" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="Unsigned32"/>
    </avp>
  </application>
</diameter>`

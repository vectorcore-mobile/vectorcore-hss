package sh

import (
	"fmt"
	"strings"

	"github.com/fiorix/go-diameter/v4/diam/dict"
)

// LoadDict registers the Sh (IMS) application dictionary with the default
// Diameter dictionary parser. Must be called before starting the server.
func LoadDict() error {
	if err := dict.Default.Load(strings.NewReader(dictXML)); err != nil {
		return fmt.Errorf("sh: load dict: %w", err)
	}
	return nil
}

const dictXML = `<?xml version="1.0" encoding="UTF-8"?>
<diameter>
  <application id="16777217" type="auth" name="Sh">
    <vendor id="10415" name="3GPP"/>
    <command code="306" short="UD" name="User-Data">
      <request>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="Destination-Realm" required="true" max="1"/>
        <rule avp="User-Identity" required="true" max="1"/>
        <rule avp="Supported-Features" required="false"/>
        <rule avp="Service-Indication" required="false"/>
        <rule avp="Data-Reference" required="true"/>
        <rule avp="Identity-Set" required="false"/>
        <rule avp="Server-Name" required="false" max="1"/>
        <rule avp="User-Name" required="false" max="1"/>
      </request>
      <answer>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Result-Code" required="false" max="1"/>
        <rule avp="Experimental-Result" required="false" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="Supported-Features" required="false"/>
        <rule avp="User-Data" required="false" max="1"/>
      </answer>
    </command>
    <!-- TS 29.329 §6.1.3 and §6.1.4: Profile-Update. -->
    <command code="307" short="PU" name="Profile-Update">
      <request>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Vendor-Specific-Application-Id" required="false" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="Destination-Host" required="false" max="1"/>
        <rule avp="Destination-Realm" required="true" max="1"/>
        <rule avp="Supported-Features" required="false"/>
        <rule avp="User-Identity" required="true" max="1"/>
        <rule avp="User-Name" required="false" max="1"/>
        <rule avp="Data-Reference" required="true"/>
        <rule avp="User-Data" required="true" max="1"/>
      </request>
      <answer>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Vendor-Specific-Application-Id" required="false" max="1"/>
        <rule avp="Result-Code" required="false" max="1"/>
        <rule avp="Experimental-Result" required="false" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="Supported-Features" required="false"/>
      </answer>
    </command>
    <!-- TS 29.329 §6.1.5 and §6.1.6: Subscribe-Notifications. -->
    <command code="308" short="SN" name="Subscribe-Notifications">
      <request>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Vendor-Specific-Application-Id" required="false" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="Destination-Host" required="false" max="1"/>
        <rule avp="Destination-Realm" required="true" max="1"/>
        <rule avp="Supported-Features" required="false"/>
        <rule avp="User-Identity" required="true" max="1"/>
        <rule avp="Service-Indication" required="false"/>
        <rule avp="Send-Data-Indication" required="false" max="1"/>
        <rule avp="Subs-Req-Type" required="true" max="1"/>
        <rule avp="Data-Reference" required="true"/>
        <rule avp="Identity-Set" required="false"/>
        <rule avp="Expiry-Time" required="false" max="1"/>
        <rule avp="One-Time-Notification" required="false" max="1"/>
        <rule avp="User-Name" required="false" max="1"/>
      </request>
      <answer>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Vendor-Specific-Application-Id" required="false" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Result-Code" required="false" max="1"/>
        <rule avp="Experimental-Result" required="false" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="Supported-Features" required="false"/>
        <rule avp="User-Data" required="false" max="1"/>
        <rule avp="Expiry-Time" required="false" max="1"/>
      </answer>
    </command>
    <command code="309" short="PN" name="Push-Notification">
      <request>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Vendor-Specific-Application-Id" required="true" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
        <rule avp="Destination-Host" required="true" max="1"/>
        <rule avp="Destination-Realm" required="true" max="1"/>
        <rule avp="Supported-Features" required="false"/>
        <rule avp="User-Identity" required="true" max="1"/>
        <rule avp="User-Name" required="false" max="1"/>
        <rule avp="User-Data" required="true" max="1"/>
      </request>
      <answer>
        <rule avp="Session-Id" required="true" max="1"/>
        <rule avp="Auth-Session-State" required="true" max="1"/>
        <rule avp="Result-Code" required="false" max="1"/>
        <rule avp="Origin-Host" required="true" max="1"/>
        <rule avp="Origin-Realm" required="true" max="1"/>
      </answer>
    </command>
    <!-- Sub-AVPs of User-Identity must be defined here so that DecodeGrouped
         resolves them in the Sh application context (appid 16777217).
         Without these definitions, go-diameter falls back to UnknownType
         and the data arrives as raw OctetString instead of UTF8String. -->
    <avp name="Public-Identity" code="601" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="UTF8String"/>
    </avp>
    <avp name="MSISDN" code="701" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="OctetString"/>
    </avp>
    <!-- AVP 702: Sh-User-Data (TS 29.329). Distinct from AVP 606 Cx-User-Data (TS 29.229). -->
    <avp name="User-Data" code="702" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="OctetString"/>
    </avp>
    <avp name="User-Identity" code="700" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="Grouped">
        <rule avp="Public-Identity" required="false" max="1"/>
        <rule avp="MSISDN" required="false" max="1"/>
      </data>
    </avp>
    <avp name="Data-Reference" code="703" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="Enumerated">
        <item code="0" name="RepositoryData"/>
        <item code="10" name="IMSPublicIdentity"/>
        <item code="11" name="IMSUserState"/>
        <item code="12" name="S-CSCFName"/>
        <item code="13" name="InitialFilterCriteria"/>
        <item code="14" name="LocationInformation"/>
        <item code="15" name="UserState"/>
        <item code="16" name="ChargingInformation"/>
        <item code="17" name="MSISDN"/>
        <item code="18" name="PSIActivation"/>
        <item code="19" name="DSAI"/>
        <item code="21" name="ServiceLevelTraceInfo"/>
        <item code="23" name="IPAddressSecureBindingInformation"/>
        <item code="24" name="ServicePriorityLevel"/>
        <item code="25" name="SMSRegistrationInfo"/>
        <item code="26" name="UEReachabilityForIP"/>
        <item code="27" name="TADSinformation"/>
        <item code="29" name="STN-SR"/>
        <item code="30" name="UE-SRVCC-Capability"/>
        <item code="31" name="ExtendedPriority"/>
        <item code="32" name="CSRN"/>
        <item code="33" name="ReferenceLocationInformation"/>
      </data>
    </avp>
    <!-- TS 29.329 §6.3.5 and table 6.3.1: Service-Indication, code 704,
         OctetString, M and V must. -->
    <avp name="Service-Indication" code="704" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="OctetString"/>
    </avp>
    <!-- TS 29.329 §6.3.9 / table 6.3.1: Server-Name 602, UTF8String, M,V
         (UDR "[ Server-Name ]", §6.1.1), so that it decodes in an Sh message. -->
    <avp name="Server-Name" code="602" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="UTF8String"/>
    </avp>
    <!-- Supported-Features and its members (TS 29.229 §6.3.29-§6.3.31,
         referenced by TS 29.329 §6.3.11-§6.3.13), so that they decode in the
         Sh application. -->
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
    <!-- TS 29.329 table 6.3.1: Subs-Req-Type 705 (M,V), Expiry-Time 709
         (V, Time), Send-Data-Indication 710 (V), One-Time-Notification 712
         (V); §6.3.6, §6.3.16, §6.3.17, §6.3.22. -->
    <avp name="Subs-Req-Type" code="705" must="M,V" must-not="-" may-encrypt="N" vendor-id="10415">
      <data type="Enumerated">
        <item code="0" name="Subscribe"/>
        <item code="1" name="Unsubscribe"/>
      </data>
    </avp>
    <avp name="Expiry-Time" code="709" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="Time"/>
    </avp>
    <avp name="Send-Data-Indication" code="710" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="Enumerated">
        <item code="0" name="USER_DATA_NOT_REQUESTED"/>
        <item code="1" name="USER_DATA_REQUESTED"/>
      </data>
    </avp>
    <avp name="One-Time-Notification" code="712" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="Enumerated">
        <item code="0" name="ONE_TIME_NOTIFICATION_REQUESTED"/>
      </data>
    </avp>
    <!-- TS 29.329 §6.3.10 and table 6.3.1: Identity-Set, code 708,
         Enumerated, V must, M must not. -->
    <avp name="Identity-Set" code="708" must="V" must-not="M" may-encrypt="N" vendor-id="10415">
      <data type="Enumerated">
        <item code="0" name="ALL_IDENTITIES"/>
        <item code="1" name="REGISTERED_IDENTITIES"/>
        <item code="2" name="IMPLICIT_IDENTITIES"/>
        <item code="3" name="ALIAS_IDENTITIES"/>
      </data>
    </avp>
  </application>
</diameter>`

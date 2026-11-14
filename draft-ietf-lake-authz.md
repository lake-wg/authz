---
title: Authorization over Lightweight Authenticated Key Exchange
docname: draft-ietf-lake-authz-latest
abbrev: Authorization over LAKE
ipr: trust200902
cat: std
submissiontype: IETF
area: Security
workgroup: LAKE Working Group
keyword: Internet-Draft
coding: utf-8
pi: # can use array (if all yes) or hash here
  toc: yes
  sortrefs: yes
  symrefs: yes
  tocdepth: 2

author:
- name: Göran Selander
  surname: Selander
  org: Ericsson AB
  country: Sweden
  email: goran.selander@ericsson.com
- name: John Preuß Mattsson
  initials: J
  surname: Preuß Mattsson
  org: Ericsson AB
  country: Sweden
  email: john.mattsson@ericsson.com
- name: Mališa Vučinić
  surname: Vučinić
  org: INRIA
  country: France
  email: malisa.vucinic@inria.fr
- name: Geovane Fedrecheski
  surname: Fedrecheski
  org: INRIA
  country: France
  email: geovane.fedrecheski@inria.fr
- name: Michael Richardson
  surname: Richardson
  org: Sandelman Software Works
  country: Canada
  email: mcr+ietf@sandelman.ca


normative:

  RFC2119:
  RFC8174:
  RFC7252:
  RFC8366:
  RFC8392:
  RFC8610:
  RFC8615:
  RFC8949:
  RFC9052:
  RFC8613:
  RFC8323:
  RFC9110:
  RFC9112:
  RFC9147:
  RFC9528:
  RFC9846:
  I-D.ietf-core-href:
  NIST-800-56A:
    author:
      -
        ins: E. Barker
        name: Elaine Barker
      -
        ins: L. Chen
        name: Lily Chen
      -
        ins: A. Roginsky
        name: Allen Roginsky
      -
        ins: A. Vassilev
        name: Apostol Vassilev
      -
        ins: R. Davis
        name: Richard Davis
    title: Recommendation for Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography - NIST Special Publication 800-56A, Revision 3
    date: 2018-04
    target: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Ar3.pdf
  NIST-800-227:
    author:
      -
        ins: G. Alagic
        name: Gorjan Alagic
      -
        ins: E. Barker
        name: Elaine Barker
      -
        ins: L. Chen
        name: Lily Chen
      -
        ins: D. Moody
        name: Dustin Moody
      -
        ins: A. Robinson
        name: Angela Robinson
      -
        ins: H. Silberg
        name: Hamilton Silberg
      -
        ins: N. Waller
        name: Noah Waller
    title: Recommendations for Key-Encapsulation Mechanisms - NIST Special Publication 800-227
    date: 2025-09
    target: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf

informative:

  RFC5280:
  RFC7593:
  RFC8137:
  RFC8995:
  RFC9031:
  I-D.ietf-cose-cbor-encoded-cert:
  I-D.ietf-iotops-7228bis:
  I-D.ietf-jose-pqc-kem:
  I-D.ietf-lake-reqs:
  I-D.ietf-lake-edhoc-impl-cons:
  I-D.ietf-lake-app-profiles:
  IEEE802.15.4:
    title: "IEEE Std 802.15.4 Standard for Low-Rate Wireless Networks"
    author:
      ins: "IEEE standard for Information Technology"
  IEEE802.1X:
    title: "IEEE Standard for Local and metropolitan area networks - Port-Based Network Access Control"
    date: February 2010
    author:
      ins: "IEEE standard for Information Technology"

venue:
  group: "Lightweight Authenticated Key Exchange"
  type: "Working Group"
  mail: "lake@ietf.org"
  arch: "https://mailarchive.ietf.org/arch/browse/lake/"
  github: "lake-wg/authz"
  latest: "https://lake-wg.github.io/authz/draft-ietf-lake-authz.html"

--- abstract

The Lightweight Authenticated Key Exchange (LAKE) protocol is intended for use in constrained scenarios.
This document specifies Authorization over LAKE, a lightweight authorization procedure using LAKE.
The procedure allows authorizing enrollment of new devices using the External Authorization Data (EAD) extension point defined in LAKE.
Authorization over LAKE is applicable to zero-touch onboarding of new devices to a constrained network leveraging trust anchors installed at manufacture time.

--- middle

# Introduction  {#intro}


For constrained IoT deployments {{I-D.ietf-iotops-7228bis}} the overhead and processing contributed by security protocols may be significant, which motivates the specification of lightweight protocols that are optimizing, in particular, message overhead (see {{I-D.ietf-lake-reqs}}).
This document describes Authorization over Lightweight Authenticated Key Exchange (LAKE), a procedure for augmenting the LAKE protocol {{RFC9528}} with third party-assisted authorization.

Authorization over LAKE involves a device, a domain authenticator, and an enrollment server.
The device and domain authenticator perform mutual authentication and authorization, assisted by the enrollment server that provides relevant authorization information to the device (a "voucher") and to the authenticator. The high-level model is similar to BRSKI {{RFC8995}}.

In this document, the target interaction for which authorization is needed is "enrollment", for example joining a network for the first time (e.g., {{RFC9031}}), but the procedure can be applied to authorize other target interactions.

The enrollment server may represent the manufacturer of the device, or some other party with information about the device from which a trust anchor has been pre-provisioned into the device.
The (domain) authenticator may represent the service provider or some other party controlling access to the network in which the device is enrolling.

Authorization over LAKE assumes that authentication between device and authenticator is performed with LAKE {{RFC9528}} and integrates the authorization procedure using the External Authorization Data (EAD) fields defined in LAKE.

Authorization over LAKE enables a low message count by performing authorization in parallel with authentication during an enrollment process, instead of in sequence, which is common for network access.
It further reuses protocol elements from LAKE, leading to reduced message sizes on constrained links.

This protocol is applicable to a wide variety of settings, and can be mapped to different authorization architectures.

## Terminology   {#terminology}

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 {{RFC2119}} {{RFC8174}} when, and only when, they appear in all capitals, as shown here.

Readers are expected to have an understanding of Concise Binary Object Representation (CBOR) {{RFC8949}}, Concise Data Definition Language (CDDL) {{RFC8610}}, and LAKE {{RFC9528}}.
{{Appendix C.1 of RFC9528}} contains some basic info about CBOR.

This document uses the acronym LAKE, expanded to Lightweight Authenticated Key Exchange, to denote the protocol specified as EDHOC in {{RFC9528}}.
LAKE is also used in place of EDHOC in descriptive terms such as LAKE message_1 or LAKE EAD item.
Identifiers defined literally in {{RFC9528}} or in IANA registries (e.g., EDHOC_Expand, the EDHOC registries, media types, and URIs) are unchanged.

# Protocol Outline {#outline}

The goal of the procedure is to enable a (potentially constrained) device (U) to enroll into a domain over a constrained link.
The device authenticates and enforces authorization of the (non-constrained) domain authenticator (V) with the help of a voucher conveying authorization information.
The voucher has a similar role as in {{RFC8366}} but should be considerably more compact.
The domain authenticator, in turn, authenticates the device and authorizes its enrollment into the domain.
The procedure also enables scenarios where only V needs to authorize U, by allowing the voucher to be optional.

The procedure is assisted by a (non-constrained) enrollment server (W) located in a non-constrained network behind the domain authenticator, e.g., on the Internet, providing information to the device (conveyed in the voucher) and to the domain authenticator as part of the protocol.

The objective of this document is to specify such a protocol that is lightweight over the constrained link, by reusing elements of LAKE {{RFC9528}} and by shifting message overhead to the non-constrained side of the network.
See illustration in {{fig-overview}}.

Note the cardinality of the involved parties. It is expected that the domain authenticator needs to handle a large unspecified number of devices, but for a given device type or manufacturer it is expected that one or a few nodes host enrollment servers.

~~~~~~~~~~~ aasvg

            Voucher_Info
+----------+      |     +---------------+           +---------------+
|          +------+---->|               |  Voucher  |               |
|          |<-----+-----+    Domain     |  Request  |   Enrollment  |
|  Device  +------o---->| Authenticator +---------->|     Server    |
|          |<---o-------+               |<----------+               |
|   (U)    |    |       |      (V)      |  Voucher  |      (W)      |
|          |    |       |               |  Response |               |
+----------+    |       +---------------+           +---------------+
              Voucher
~~~~~~~~~~~
{: #fig-overview title="Overview of the message flow. LAKE is used on the constrained link between U and V. Voucher_Info and Voucher are sent in LAKE External Authorization Data (EAD). The link between V and W is not constrained." artwork-align="center"}



# Assumptions

The procedure supports both the case where U is the LAKE Initiator and the case where U is the LAKE Responder.
For clarity, this document presents the protocol with U as the Initiator, except in {{reverse-u-responder}}, which presents the case where U is the Responder.

The protocol is based on the following pre-existing relations between the device (U), the domain authenticator (V), and the enrollment server (W), see {{fig-trust}}.

* U and W have an explicit relation: U is configured with a public key of W, see {{device}}.
* V and W have an implicit relation, e.g., based on web PKI with trusted CA certificates, see {{domain-auth}}.
* U and V need not have any previous relation. This protocol establishes a relation between U and V.

Each of the three parties can gain protected communication with the other two during the protocol.

V may be able to access credentials over non-constrained networks, but U may be limited to constrained networks. Implementations wishing to leverage the zero-touch capabilities of this protocol are expected to support transmission of credentials from V to U by value during the LAKE exchange, which will impact the message size depending on the type of credential used.

~~~~~~~~~~~ aasvg


         Explicit relation (e.g., from device manufacturer)
     | <---------------------------------------------------> |
     |                                                       |
+----+-----+            +---------------+            +-------+-------+
|          |            |               |            |               |
|  Device  |    con-    |    Domain     |  not con-  |   Enrollment  |
|          |  strained  | Authenticator |  strained  |     Server    |
|   (U)    |  network   |      (V)      |  network   |      (W)      |
|          |            |               |            |               |
+----+-----+            +-------+-------+            +-------+-------+
     |                          |                            |
     | <----------------------> | <------------------------> |
          No previous relation        Implicit relation
                                    (e.g., web PKI based)
~~~~~~~~~~~
{: #fig-trust title="Overview of pre-existing relations." artwork-align="center"}



## Device (U) {#device}

To authenticate to V, the device (U) runs LAKE in the role of Initiator with authentication credential CRED_U, for example, an X.509 certificate {{RFC5280}}, a C509 certificate {{I-D.ietf-cose-cbor-encoded-cert}}, or a CBOR Web Token (CWT, {{RFC8392}}). CRED_U may, for example, be carried by value in ID_CRED_I of LAKE message_3, or be provisioned to V over a non-constrained network thus leveraging a compact credential identifier in ID_CRED_I (see {{fig-protocol}}).

U also needs to identify itself to W, for which it reuses ID_CRED_U (see {{reuse}}).
Note that while ID_CRED_U is typically treated as a field that only needs to be understood between two LAKE peers (here U and V), in this case ID_CRED_U also MUST be formatted in a way that it is unambiguous to W.
W will use ID_CRED_U to determine if the device with this identifier is authorized to enroll with V.

U is also provisioned with information about W:

* A static public key of W (PK_W) used to establish secure communication with the enrollment server (see {{U-W}}).
* Location information about the enrollment server (LOC_W) that can be used by V to reach W, encoded as a Constrained Resource Identifier (CRI) {{I-D.ietf-core-href}}.

## Domain Authenticator (V) {#domain-auth}

To authenticate to U, the domain authenticator (V) runs LAKE in the role of Responder with an authentication credential CRED_V containing a public key of V, see {{V_2}}. This proves to U the possession of the private key corresponding to the public key of CRED_V. CRED_V typically needs to be transported to U in a LAKE message (using  ID_CRED_R = CRED_V, see {{Section 3.5.2 of RFC9528}}) since there is no previous relation between U and V.

V and W need to establish a secure (confidentiality and integrity protected) connection for the Voucher Request/Response protocol.
Furthermore, W needs to access the same credential CRED_V that V uses with U (to compute the Voucher), and V needs to prove to W the possession of the private key corresponding to the public key of CRED_V.
V MUST authenticate to W using the same credential CRED_V as with U.

Note that the type of credential used by V will depend on what is supported by U and W.
U can signal its supported credential types by advertising LAKE Application Profiles {{I-D.ietf-lake-app-profiles}}, specifically by using the "cred_types" element.

Regarding the secure channel between V and W, the choice of protocols may affect which type of credential and LAKE methods should be used by V.
For example, in case V and W select (D)TLS {{RFC9846}} {{RFC9147}} for the secure channel and PoP, then CRED_V is an X.509 certificate and the LAKE method used by V is signature-based.
Some of the possible combinations of protocols to secure the connection between V and W are listed in {{creds-table}} below.

| Secure channel between V and W | Proof of Possession from V to W | Type of CRED_V | LAKE method used by V |
|--|--|--|--|
| (D)TLS 1.3 with mutual authentication, where V is the client and W is the server. | Provided by (D)TLS. | Restricted to types that are supported by both (D)TLS and LAKE, e.g., X.509 certificates. | V MUST authenticate using a signature. |
| (D)TLS 1.3, where V is the client and W is the server. | Run a LAKE session on top of the TLS-protected channel. | Any type supported by LAKE, e.g., X.509 certificates, C509 certificates, CWT, or CCS. | Any method may be used. |
| LAKE and OSCORE, where V is the Initiator and W is the Responder.    | Already provided by LAKE during the setup of the secure channel. | Any type supported by LAKE. | Any method may be used. |
{: #creds-table title="Examples of how to secure the connection between V and W." cols="l l l"}

Note also that the secure connection between V and W may be long-lived and reused for multiple voucher requests/responses.

Other details about the proof of possession related to CRED_V and about the transport of CRED_V are out of the scope of this document.



## Enrollment Server (W) {#authz-server}

The enrollment server (W) is assumed to have the private key corresponding to PK_W, which is used to establish secure communication with the device (see {{U-W}}).
W provides to U the authorization decision for enrollment with V in the form of a voucher (see {{voucher}}).
Authorization policies are out of scope for this document.

Authentication credentials and communication security with V is described in {{domain-auth}}.
To calculate the voucher, W needs access to the hash of LAKE message_1 and message_2 (H_12), ID_CRED_U, and CRED_V as used in the LAKE session between U and V, see {{voucher}}.

* W MUST verify that CRED_V is bound to the secure connection between W and V
* W MUST verify that V is in possession of the private key corresponding to the public key of CRED_V

W needs to be available during the execution of the protocol between U and V.

W may hold more than one private key corresponding to a PK_W, for example when PK_W is updated for newly provisioned devices while devices provisioned with a previous PK_W are still deployed.
W determines the private key to use from ID_CRED_U, see {{voucher_request}}.
In this way, LOC_W does not need to change when a new PK_W is introduced.

# The Protocol {#protocol}

## Overview {#protocol-overview}

The protocol consists of three security sessions going on in parallel:

1. The LAKE session between device (U) and (domain) authenticator (V)
2. Voucher Request/Response between authenticator (V) and enrollment server (W)
3. An exchange of voucher-related information, including the voucher itself, between device (U) and enrollment server (W), mediated by the authenticator (V).

{{fig-protocol}} provides an overview of the message flow detailed in this section. An outline of LAKE is given in {{Section 2 of RFC9528}}.

~~~~~~~~~~~ aasvg

U                              V                                       W
|                              |                                       |
|                              |                                       |
|                              |        Establish secure channel       |
|                              +<---  ---  ---  ---  ---  ---  ---  -->|
|                              |      (e.g., TLS with server cert.)    |
|                              |                                       |
|                              |   Proof of possession w.r.t. CRED_V   |
|                              +<---  ---  ---  ---  ---  ---  ---  -->|
|                              |            (e.g., LAKE)               |
|                              |                                       |
|                              |                                       |
|                              |                                       |

------------------------------------------------------------------------
                          CORE PROTOCOL

|                              |                                       |
|                              |                                       |
|          LAKE message_1      |                                       |
+----------------------------->|                                       |
|                              |                                       |
|          LAKE message_2      |                                       |
|<-----------------------------+                                       |
|                              |                                       |
|                              |                                       |
|          LAKE message_3      |                                       |
+----------------------------->|                                       |
|    (EAD_3 = LOC_W, EK_CT)    |                                       |
|                              |                                       |
|                              |        Voucher Request (VREQ)         |
|                              +-------------------------------------->|
|                              |           (SS, EK_CT, H_12,           |
|                              |        ID_CRED_U, Fetch_CRED_U)       |
|                              |                                       |
|                              |        Voucher Response (VRES)        |
|                              |<--------------------------------------+
|                              |         (?Voucher, ?CRED_U)           |
|                              |                                       |
|          LAKE message_4      |                                       |
|<-----------------------------+                                       |
|        (?EAD_4 = Voucher)    |                                       |
|                              |                                       |

~~~~~~~~~~~
{: #fig-protocol title="Overview of Authorization over LAKE: W-assisted authorization of U and V to each other: LAKE between U and V, and Voucher Request/Response between V and W. Before the protocol, V and W are assumed to have established a secure channel and performed proof of possession of relevant keys. Credential lookup of CRED_U may involve W or other credential database." artwork-align="center"}



## Reuse of LAKE {#reuse}

The protocol illustrated in {{fig-protocol}} reuses several components of LAKE:

* SUITES_I includes the cipher suite for LAKE selected by U, and also defines the algorithms used between U and W (see {{Section 3.6 of RFC9528}}):

    * LAKE AEAD algorithm: used to generate the voucher
    * LAKE hash algorithm: used for key derivation
    * LAKE key exchange algorithm: used to calculate the shared secret between U and W

* EAD_3, EAD_4 are the External Authorization Data message fields of message_3 and message_4, respectively, see {{Section 3.8 of RFC9528}}.
This document specifies two new EAD items, with ead_label = TBD1 and TBD2, see {{iana-ead}}.

* ID_CRED_I and ID_CRED_R are used to identify the authentication credentials CRED_U and CRED_V, respectively.
In this document, ID_CRED_U denotes the identifier of CRED_U, i.e., ID_CRED_I when U is the Initiator and ID_CRED_R when U is the Responder (see {{reverse-u-responder}}).
V may obtain CRED_U from W by setting the Fetch_CRED_U flag in the Voucher Request, see {{voucher_request}}.
By default, CRED_V is transported in ID_CRED_R in message_2, see {{V_2}}.

The protocol also reuses the EDHOC_Extract and EDHOC_Expand key derivation from LAKE (see {{Section 4 of RFC9528}}).

The intermediate pseudo-random key PRK is derived using EDHOC_Extract():

  * PRK = EDHOC_Extract(salt, IKM)
    * where salt = 0x (the zero-length byte string)
    * Computation of IKM depends on the LAKE key exchange algorithm of the selected cipher suite SS.
      * If the algorithm is based on Diffie-Hellman, IKM is computed as an ECDH cofactor Diffie-Hellman shared secret from the public key of W, PK_W, and the private key corresponding to G_U (or vice versa), see Section 5.7.1.2 of {{NIST-800-56A}} and {{U-W}}.
      * If the algorithm is a Key Encapsulation Mechanism (KEM), IKM is the KEM shared secret resulting from encapsulating PK_W, see Section 2.2 of {{NIST-800-227}}. For example, the use of ML-KEM in COSE is currently being specified at {{I-D.ietf-jose-pqc-kem}}.

The output keying material OKM is derived from PRK using EDHOC_Expand(), which is defined in terms of the LAKE hash algorithm of the selected cipher suite SS, see {{Section 4.1.2 of RFC9528}}:

* OKM = EDHOC_Expand(PRK, info, length)

  where

~~~~~~~~~ cddl
info = (
   info_label : int,
   context : bstr,
   length : uint,
)
~~~~~~~~~~

Finally, since the authorization flow happens in LAKE message_3 and message_4, the protocol is also compatible with LAKE application profiles, as defined in {{I-D.ietf-lake-app-profiles}} where advertisement of supported profiles happens in message_1 and message_2.
This can be used, for example, to enable U or V to learn about each other's capability for executing this protocol, see {{app-profile}}.
Specifically, support for this protocol can be advertised by indicating support for EAD items defined in this document.

## Device <-> Enrollment Server (U <-> W) {#U-W}

The protocol between U and W is carried between U and V in message_3 and message_4 ({{U-V}}), and between V and W in the Voucher Request/Response ({{V-W}}). The data is protected between the endpoints using secret keys derived from a shared secret (see {{reuse}}) as further detailed in this section.

### Voucher_Info {#voucher_info}

The external authorization data EAD_3 contains an EAD item with ead_label = TBD1 and ead_value = Voucher_Info, which is a CBOR byte string:

~~~~~~~~~~~ cddl
Voucher_Info = bstr .cborseq Voucher_Info_Seq

Voucher_Info_Seq = [ ; used as a CBOR sequence, not array
    LOC_W: CRI,
    EK_CT: bstr,
]
~~~~~~~~~~~

where

* LOC_W is a CRI used by V to locate W, where CRI is defined in {{Section 5.1 of I-D.ietf-core-href}}.
* EK_CT is a field containing either an ephemeral Diffie-Hellman key or a KEM ciphertext, depending on the LAKE key exchange algorithm of the selected cipher suite SS:
  * if the algorithm is based on Diffie-Hellman, the device generates an ephemeral Diffie-Hellman key pair, where the public part G_U is placed in the EK_CT field. The private part of G_U will be used to decrypt and verify the voucher, see {{voucher}} and {{reuse}}.
  * if the algorithm is a KEM, the device performs key encapsulation using the public key of W, PK_W, and places the resulting ciphertext CT in the EK_CT field. Here, the secret emitted by the encapsulation mechanism will be used to decrypt and verify the voucher, see {{voucher}} and {{reuse}}.

The sign of the ead_label TBD1 is usually negative, indicating that the EAD item is critical, see {{Section 3.8 of RFC9528}}; a positive sign (non-critical) is allowed when the voucher is optional.
A positive sign allows U to complete the LAKE session with a V that does not support this protocol, in which case no voucher request is made.

### Voucher {#voucher}

If W generates a Voucher, as determined by the application, the external authorization data EAD_4 contains an EAD item with ead_label = -TBD2 and ead_value = Voucher.

The voucher is an assertion to U that W has authorized V.
It is encrypted using the LAKE AEAD algorithm of the selected cipher suite SS specified in SUITES_I of LAKE message_1.
It consists of the 'ciphertext' field of a COSE_Encrypt0 object {{RFC9052}}, which is a byte string, as defined below.

~~~~~~~~~~~ cddl
Voucher = bstr
~~~~~~~~~~~

Its corresponding plaintext value consists of an opaque field that can be used by W to convey information to U, such as a voucher scope.
The authentication tag present in the ciphertext is also bound to the current LAKE session, the identity of U, and the credential of V as described below.

* The encryption key K and nonce IV are derived as specified below.
* 'protected' is a byte string of size 0
* 'plaintext' and 'external_aad' as below:

~~~~~~~~~~~ cddl
plaintext = (
    ?OPAQUE_INFO: bstr
)
~~~~~~~~~~~
~~~~~~~~~~~ cddl
external_aad = (
    H_12:         bstr,
    ID_CRED_U:    bstr,
    CRED_V:       bstr,
)
~~~~~~~~~~~

where

* OPAQUE_INFO is an opaque field provided by the application.
If present, it will contain application data that W may want to convey to U, e.g., a voucher scope.
Note that OPAQUE_INFO is opaque when viewed as an information element in LAKE.
It is opaque to V, while the application in U and W can read its contents.

* H_12 is H(H(message_1), message_2), used to bind the voucher to the current LAKE session. It is computed using the LAKE hash algorithm of the selected cipher suite SS specified in SUITES_I of LAKE message_1. H_12 is sent to W as part of the voucher request, see {{voucher_request}}.

* ID_CRED_U is the identifier of CRED_U transmitted via the voucher request. It is a CBOR byte string whose value is the CBOR encoding of the ID_CRED_U map. This is the encoding of ID_CRED_U as used in context_3 or context_2 when U is the Initiator or the Responder, respectively (see {{Section 5.4.2 of RFC9528}} and {{Section 5.3.2 of RFC9528}}), i.e., the full CBOR map, including when the compact encoding of {{Section 3.5.3.2 of RFC9528}} is used in message_3 or message_2. Wrapping the map in a byte string lets V and W handle it as opaque bytes, so that W computes the same external_aad as U without decoding and re-encoding the map, which may not reproduce the encoding used by U (see {{Section 3.5.3 of RFC9528}}). This follows the rationale for the COSE protected header in {{Section 3 of RFC9052}}.

* CRED_V is the credential used by V to authenticate to U and W, see {{V_2}} and {{creds-table}}.

The derivation of K = EDHOC_Expand(PRK, info, length) uses the following input to the info struct (see {{reuse}}):

* info_label = 2
* context  = h'' (the empty CBOR string)
* length is length of the key of the LAKE AEAD algorithm in bytes

The derivation of IV = EDHOC_Expand(PRK, info, length) uses the following input to the info struct (see {{reuse}}):

* info_label = 3
* context = h''  (the empty CBOR string)
* length is length of the nonce of the LAKE AEAD algorithm in bytes

## Device <-> Authenticator (U <-> V) {#U-V}

This section describes the processing in U and V, which includes the LAKE protocol, see {{fig-protocol}}. Normal LAKE processing is omitted here.

### Message 1 {#m1}

#### Processing in U

U composes LAKE message_1 using authentication method, identifiers, etc. according to an agreed application profile, see {{Section 3.9 of RFC9528}}.
The selected cipher suite, in this document denoted SS, applies also to the interaction with W as detailed in {{reuse}}, in particular, with respect to the key exchange algorithm used between U and W.
U sends LAKE message_1 to V.

#### Processing in V

V processes LAKE message_1 as specified in {{RFC9528}}.

Note that as part of normal LAKE processing, U and V negotiate a selected cipher suite SS, as specified in {{Section 6.3.1 of RFC9528}}.

### Message 2 {#m2}

#### Processing in V  {#V_2}

V composes LAKE message_2 as specified in {{Section 5.3.2 of RFC9528}}.

The type of CRED_V may depend on the selected mechanism for the establishment of a secure channel between V and W, See {{creds-table}}.

In case the network between U and V is constrained, it is recommended that CRED_V be a CWT Claims Set (CCS) {{RFC8392}}.
The CCS contains the public authentication key of V encoded as a COSE_Key in the 'cnf' claim, see {{Section 3.5.2 of RFC9528}}.
ID_CRED_R contains the CWT Claims Set with 'kccs' as COSE header_map, see {{Section 10.6 of RFC9528}}.

#### Processing in U

U receives LAKE message_2 from V and processes it as specified in {{Section 5.3.3 of RFC9528}}.
At this stage, V has proven possession of the private key corresponding to CRED_V, but U does not know whether V is authorized.
If a Voucher is used, U learns this when it verifies the Voucher in message_4, see {{m4}}.

### Message 3

#### Processing in U

U prepares LAKE message_3 with EAD item (TBD1, Voucher_Info) included in EAD_3, where Voucher_Info is specified in {{U-W}}.
The sign of ead_label is specified in {{voucher_info}}.

#### Processing in V {#V_3}

V receives LAKE message_3 from U and processes it as specified in {{Section 5.4.3 of RFC9528}}, with the additional step of processing the EAD item in EAD_3.
If the EAD item is critical and V does not recognize it or it contains information that V cannot process, then V MUST abort the LAKE session, see {{Section 3.8 of RFC9528}}.
The Voucher_Info EAD item triggers the voucher request to W as described in {{V-W}}.
The exchange between V and W needs to be completed successfully for the LAKE session to be continued.
That is, if V does not receive a valid Voucher Response from W, then V MUST abort the LAKE session with U.

As part of normal processing of LAKE message_3, V must verify the credential of U.
It is up to the application to decide whether to verify the credential of U before or after the voucher request to W, see pre- and post-verification processing of EAD items in {{I-D.ietf-lake-edhoc-impl-cons}}.

In case V has access to a credential database, it MAY query it with ID_CRED_I to obtain a corresponding CRED_U and verify the identity of U before making the Voucher request to W.
If the verification of CRED_U fails, the LAKE session is aborted.
In this scenario, the EAD item in EAD_3 is processed as a post-verification item {{I-D.ietf-lake-edhoc-impl-cons}}.

Alternatively, V MAY proceed and perform a voucher request and wait for a voucher response.
If the response contains CRED_U, V then continues processing LAKE message_3 where it verifies the credential of U.
Even upon reception of a successful voucher response from W, if the verification of CRED_U fails, the LAKE session is aborted.
In this scenario, the EAD item in EAD_3 is processed as a pre-verification item {{I-D.ietf-lake-edhoc-impl-cons}}.

In case V fails to obtain CRED_U, V MUST abort the LAKE session with U.

### Message 4 {#m4}

#### Processing in V  {#V_4}

At this point, V has authenticated U and received a valid voucher response from W as described in {{V-W}}.
A valid voucher response indicates that W has authorized U, regardless of whether it contains a Voucher.

V prepares LAKE message_4 where, if the voucher response contains a voucher, V includes the critical EAD item (-TBD2, Voucher) in EAD_4, i.e., ead_label = -TBD2 and ead_value = Voucher, as specified in {{voucher}}.

#### Processing in U

U receives LAKE message_4 from V and processes it as specified in {{Section 5.5.3 of RFC9528}}, with the additional step of processing EAD_4.

If EAD_4 contains an EAD item with label = -TBD2, U MUST verify the Voucher using H_12, ID_CRED_U, CRED_V, and the keys derived as in {{voucher}}.
If the verification fails then U MUST abort the LAKE session.
If U sent Voucher_Info as a critical EAD item and does not receive a Voucher, i.e., EAD_4 does not contain an EAD item with label = -TBD2 or message_4 is not received, U MUST abort the LAKE session.
If U sent Voucher_Info as a non-critical EAD item and does not receive a Voucher, U completes the LAKE session without an assertion from W that V is authorized, see {{voucher_info}}.
Whether U interacts with V in this case is determined by the application in U.

If U does not recognize the EAD item or the EAD item contains information that U cannot process, then U MUST abort the LAKE session, see {{Section 3.8 of RFC9528}}.

If OPAQUE_INFO is present, it is made available to the application.

## Authenticator <-> Enrollment Server (V <-> W) {#V-W}

It is assumed that V and W have set up a secure connection, W has accessed the authentication credential CRED_V to be used in the LAKE session between V and U, and that W has verified that V is in possession of the private key corresponding to CRED_V, see {{domain-auth}} and {{authz-server}}.
V and W run the Voucher Request/Response protocol over the secure connection.

### Voucher Request {#voucher_request}

#### Processing in V

V sends the voucher request to W.
The Voucher Request SHALL be a CBOR array as defined below:

~~~~~~~~~~~ cddl
Voucher_Request = [
    SS:             int,
    EK_CT:          bstr,
    H_12:           bstr,
    ID_CRED_U:      bstr,
    Fetch_CRED_U:   bool,
]
~~~~~~~~~~~

where

* SS is the selected cipher suite used in the LAKE session between U and V.
* EK_CT is either an ephemeral DH public key or a KEM ciphertext set by U, as defined in {{U-W}}.
* H_12 corresponds to H(H(message_1), message_2). It is computed as defined in {{voucher}}.
* ID_CRED_U is an identifier of CRED_U and is used as the identity of U during protocol execution, see {{device}}. It is encoded as in {{voucher}}.
* Fetch_CRED_U is a flag indicating whether W should try to retrieve and return the credential CRED_U corresponding to ID_CRED_U.

#### Processing in W

W receives and parses the voucher request received over the secure connection with V.
W extracts from Voucher_Request:

* SS - the selected cipher suite.
* EK_CT - either an ephemeral DH public key or a KEM ciphertext.
* H_12 - the hash of message_1 and message_2.
* ID_CRED_U - the identity of U.
* Fetch_CRED_U - flag indicating whether V requests W to return CRED_U.

W verifies that it supports the cipher suite SS, and uses the corresponding LAKE Key Exchange Algorithm to determine whether EK_CT contains an ephemeral Diffie-Hellman public key or a KEM ciphertext.

W uses H_12 as a session identifier, and associates it with the device identity ID_CRED_U.
Note that EK_CT is unique, as the ephemeral key or the ciphertext must not be reused, therefore H_12 is expected to be unique.

If processing fails up until this point, the protocol SHALL be aborted with an error code signaling a generic issue with the request, see {{rest-voucher-request}}.

W uses ID_CRED_U to look up the associated authorization policies for U and enforces them. This is out of scope for the specification.

If ID_CRED_U is known by W, but authorization fails, the protocol SHALL be aborted with an error code signaling an access control issue, see {{err-handling}} and {{rest-voucher-request}}.

If Fetch_CRED_U is true, W uses ID_CRED_U to try to retrieve the corresponding credential CRED_U.
If the retrieval succeeds, W MUST include CRED_U in the voucher response, see {{voucher_response}}.
If the retrieval fails, W sends the voucher response without CRED_U.
If Fetch_CRED_U is false, W MUST NOT include CRED_U in the voucher response.

### Voucher Response {#voucher_response}

#### Processing in W

In case a Voucher is needed (as determined by the application), W retrieves CRED_V associated with the secure connection with V, and constructs the Voucher for the device with identifier ID_CRED_U (see {{voucher}}).
Note that W cannot determine from the voucher request whether U requires a Voucher; the application in W is expected to issue a Voucher for devices configured to require one, see {{m4}}.

W generates the voucher response and sends it to V over the secure connection.
The Voucher_Response SHALL be a CBOR map as defined below:

~~~~~~~~~~~ cddl
Voucher_Response = {
    ? 1:            bstr,    ; Voucher
    ? 2:            bstr,    ; CRED_U
    * int => any,
}
~~~~~~~~~~~

where

* Voucher, with label 1, is defined in {{voucher}}, if present.
* CRED_U, with label 2, is the credential of U corresponding to ID_CRED_U passed in the voucher request. CRED_U is included only if Fetch_CRED_U was set in the voucher request and W successfully retrieved the credential.

The map labels are taken from the "Voucher Response Parameters" registry, see {{iana-vres}}.
Since both parameters are optional, the use of labels allows V to determine which of them is present in the Voucher_Response.
The labels also allow extending the Voucher_Response with additional parameters.

W signals the successful processing of Voucher_Request via a status code in the REST interface, as defined in {{rest-voucher-request}}.

#### Processing in V

V receives the voucher response from W over the secure connection.
V parses Voucher_Response and extracts the Voucher and CRED_U, if present.
V MUST ignore any parameter with a label that it does not recognize.
If the voucher response is successfully received from W, then V responds to U with LAKE message_4 as described in {{V_4}}.

## Error Handling {#err-handling}
This section specifies a new LAKE error code and how it is used by this protocol.

### LAKE Error "Access denied"

This section specifies the new LAKE error "Access denied", see {{fig-error-codes}}.

~~~~~~~~~~~ aasvg
+----------+----------------+----------------------------------------+
| ERR_CODE | ERR_INFO Type  | Description                            |
+==========+================+========================================+
|     TBD3 | error_content  | Access denied                          |
+----------+----------------+----------------------------------------+
~~~~~~~~~~~
{: #fig-error-codes title="LAKE error code and error information for 'Access denied'."}

Error code TBD3 is used to indicate to the receiver that access control has been applied and the sender has aborted the LAKE session.
The ERR_INFO field is of type error_content, which is a CBOR array consisting of an integer and an optional byte string.

~~~~~~~~~~~ cddl
error_content = [
  REJECT_TYPE:      int,
  ? REJECT_INFO:    bstr,
]
~~~~~~~~~~~

Where:

* REJECT_TYPE specifies the type and handling of the optional REJECT_INFO field.
* REJECT_INFO, if present, provides verifiable and actionable information to the receiver about the error, so that an automated action may be taken to try to obtain access, e.g., in the form of a retry request.

~~~~~~~~~~~ aasvg
+-------------+---------------+--------------------------------------+
| REJECT_TYPE | REJECT_INFO   | Description                          |
+=============+===============+======================================+
|           0 | -             | No REJECT_INFO                       |
+-------------+---------------+--------------------------------------+
|           1 | bstr          | REJECT_INFO from trusted third party |
+-------------+---------------+--------------------------------------+
~~~~~~~~~~~
{: #fig-reject title="REJECT_TYPE and REJECT_INFO for 'Access denied'."}

### Error handling in W, V, and U

This protocol uses the LAKE Error "Access denied" in the following way:

* W generates error_content and transfers it to V via the secure connection.
  If REJECT_TYPE is 1, then REJECT_INFO is encrypted from W to U using the LAKE AEAD algorithm.
  W signals the error via an appropriate status code in the REST interface, as defined in {{rest-voucher-request}}.
* V receives error_content, prepares an "Access denied" LAKE error message, and sends it to U.
* U receives the error message and extracts the error_content.
  If REJECT_TYPE is 1, then U decrypts REJECT_INFO, based on which it may retry to gain access.

The encryption of REJECT_INFO follows a procedure analogous to the one defined in {{voucher}}, with the following differences:

~~~~~~~~~~~ cddl
plaintext = (
    OPAQUE_INFO:   bstr,
 )
~~~~~~~~~~~
~~~~~~~~~~~ cddl
external_aad = (
    H_12:          bstr,
 )
~~~~~~~~~~~

where

* OPAQUE_INFO is an opaque field that contains actionable information about the error.
  It may contain, for example, a list of suggested Vs through which U should join instead.

* H_12 is the hash of LAKE message_1 and message_2, obtained from the associated voucher request, see {{voucher_request}}.

## Reverse flow with U as Responder {#reverse-u-responder}

This section presents a protocol variant in which U is the LAKE Responder.
This may allow optimizations in certain constrained network technologies.
For example, one use case is having V broadcast message_1, to which U responds with a message_2 whose EAD_2 field contains Voucher_Info.

Note that this is different from the LAKE reverse message flow defined in {{Appendix A.2.2 of RFC9528}}, since no assumption is made about whether U or V is a CoAP server {{RFC7252}}.

### Baseline: U is the Initiator {#u-initiator}

For clarity, the regular flow with U as Initiator, as described in {{protocol-overview}} and {{U-V}}, is presented first.
Note that Voucher_Info and Voucher are carried in LAKE message_3 and message_4, respectively.
{{fig-u-initiator}} and {{fig-u-responder}} show the usual case, where U requires a Voucher and therefore sends Voucher_Info as a critical EAD item, see {{voucher_info}}.

~~~~~~~~~~~ aasvg
+-----+-----+                   +-----------+
|     U     |                   |     V     |
| Initiator |                   | Responder |
+-----+-----+                   +-----+-----+
      |                               |
      |        LAKE message_1         |
      +------------------------------>|
      |                               |
      |        LAKE message_2         |
      +<------------------------------|
      |                               |
      |        LAKE message_3         |                              W
      +------------------------------>|                              |
      | EAD_3 = (-TBD1, Voucher_info) |                              |
      |                               |             VREQ             |
      |                               +----------------------------->|
      |                               |        (SS, EK_CT, H_12,     |
      |                               |    ID_CRED_U, Fetch_CRED_U)  |
      |                               |                              |
      |                               |             VRES             |
      |                               |<-----------------------------+
      |                               |      (?Voucher, ?CRED_U)     |
      |                               |
      |        LAKE message_4         |
      +<------------------------------|
      |   ?EAD_4 = (-TBD2, Voucher)   |
      |                               |
~~~~~~~~~~~
{: #fig-u-initiator title="In the regular flow, U is the LAKE Initiator." artwork-align="center"}

In the regular flow, once message_4 processing is finalized (including processing of EAD_4), V knows that W has authorized U, since it received a valid voucher response.
If U received and verified a Voucher, U knows that W has authorized V, and both U and V are authorized to interact.
The case where U does not receive a Voucher is specified in {{m4}}.

### U is the Responder {#u-responder}

The protocol also works with U as the LAKE Responder, a setup referred to as the "reverse flow", as shown in {{fig-u-responder}}.

This variant is presented as a set of changes to the regular protocol flow.
That is, this section only describes the differences in processing, when compared to the regular flow.

Here is a summary of the changes needed in the reverse flow:

* Voucher_Info and Voucher are transported in LAKE message_2 and message_3, respectively (instead of message_3 and message_4).
* The EAD_2 and EAD_3 fields carry the Voucher_Info and Voucher EAD items, respectively, see {{reverse-u-w}}.
* The VREQ / VRES protocol takes place between message_2 and message_3.
* CRED_V is transported in ID_CRED_I in message_3 (instead of ID_CRED_R in message_2).
* SUITES_I is prepared by V (instead of U), hence the selected cipher suite SS is chosen by V (instead of U).
* ID_CRED_U is ID_CRED_R (instead of ID_CRED_I).

~~~~~~~~~~~ aasvg
+-----+-----+                   +-----------+
|     U     |                   |     V     |
| Responder |                   | Initiator |
+-----+-----+                   +-----+-----+
      |                               |
      |       Trigger Message         |
      +- - - - - - - - - - - - - - - >|
      |                               |
      |        LAKE message_1         |
      +<------------------------------|
      |                               |
      |        LAKE message_2         |                              W
      +------------------------------>|                              |
      | EAD_2 = (-TBD1, Voucher_info) |                              |
      |                               |             VREQ             |
      |                               +----------------------------->|
      |                               |       (SS, EK_CT, H_12,      |
      |                               |    ID_CRED_U, Fetch_CRED_U)  |
      |                               |                              |
      |                               |             VRES             |
      |                               |<-----------------------------+
      |                               |      (?Voucher, ?CRED_U)     |
      |                               |
      |      LAKE message_3           |
      +<------------------------------|
      |   ?EAD_3 = (-TBD2, Voucher)   |
      |                               |
      |                               |
~~~~~~~~~~~
{: #fig-u-responder title="Reverse flow, where U is the LAKE Responder." artwork-align="center"}

The following sections detail how the processing of the reverse flow changes in each of the three security sessions (U-W, U-V, V-W), when compared to the baseline regular flow described in sections {{protocol-overview}} to {{err-handling}}.

#### Reverse U <-> W {#reverse-u-w}

The protocol between U and W is carried between U and V in message_2 and message_3, and between V and W in the Voucher Request/Response ({{V-W}}).

Voucher_Info:

* Voucher_Info is carried in EAD_2.
* It uses an EAD item with ead_label = TBD1 and ead_value = Voucher_Info.

Voucher:

* The Voucher is carried in EAD_3.
* It uses a critical EAD item with ead_label = -TBD2 and ead_value = Voucher.

#### Reverse U <-> V {#reverse-u-v}

Message 1:

* V composes message_1 and sends it to U.
* U processes message_1 and extracts SS.

Message 2:

* U composes message_2 with an EAD item (TBD1, Voucher_Info) included in EAD_2.
* U sends message_2 to V.
* V processes message_2 and the EAD item in EAD_2, extracting the Voucher_Info struct.
* V sends the voucher request to W.

Here, V can choose to validate CRED_U before or after making the voucher request, depending on application requirements and availability of CRED_U, as detailed in {{U-V}}.

Message 3:

* V receives the voucher response from W.
* V sends message_3 where, if the voucher response contains a voucher, the critical EAD item (-TBD2, Voucher) is included in EAD_3.
* U processes message_3 and EAD_3 as specified for message_4 and EAD_4 in {{m4}}.

The reverse flow does not require sending a final LAKE message_4.

#### Reverse V <-> W {#reverse-v-w}

Processing in V:

* The Voucher_Request fields are prepared as defined in {{voucher_request}}, with the following changes:
  * EK_CT is as extracted from the EAD_2 field of message_2.
  * ID_CRED_U is ID_CRED_R, as received in message_2.

Processing in W happens as specified in {{voucher_request}}.

### Interoperability considerations

A Device (U) MUST implement one of the two flows, and it MAY choose to implement both.

V MUST support both regular and reverse flows.

From the point of view of W, there is no difference whether U and V run as LAKE Initiator or Responder.

A U that sends Voucher_Info with a positive ead_label MUST be prepared to complete the LAKE session without receiving a Voucher, including, in the regular flow, without receiving LAKE message_4.

### Security implications

Voucher_Info and Voucher inherit the protection of the LAKE messages that carry them: message_2 and message_3 in the reverse flow, message_3 and message_4 in the regular flow.
In the reverse flow, Voucher_Info is sent in EAD_2, which is encrypted, but the encryption only provides confidentiality against passive attacks, see {{Section 9.1 of RFC9528}}.
In the regular flow, Voucher_Info is sent in EAD_3, which is only readable by the holder of the private key corresponding to CRED_V.
However, since there is no previous relation between U and V (see {{domain-auth}}), U does not know whether V is authorized until it verifies the Voucher.
Thus, in both flows, U may reveal Voucher_Info to a V that is not authorized.
The Voucher is authenticated by W in both flows.

# REST Interface at W {#rest_interface}

The interaction between V and W is enabled through a RESTful interface exposed by W.
This RESTful interface MAY be implemented using either HTTP {{RFC9110}} {{RFC9112}} or CoAP {{RFC7252}}.
V SHOULD access the resources exposed by W through the protocol indicated by the scheme of LOC_W.

## Scheme "https" {#scheme-https}
In case the scheme indicates "https", V MUST perform a TLS handshake with W and access the resources defined in {{uris}} using HTTP.
If the authentication credential CRED_V can be used in a TLS handshake, e.g., it is an X.509 certificate of a signature public key, then V SHOULD use it to authenticate to W as a client.
If V does not do so (e.g., the format of CRED_V cannot be used in TLS, or the public key of CRED_V is a static key to use for key exchange), then V first performs a TLS handshake with W, potentially using an alternative, compatible authentication credential to authenticate to W.
V MUST then perform a LAKE session over the established TLS connection with W, using CRED_V as its authentication credential and thus proving to W the possession of the private key corresponding to CRED_V.
Performing the LAKE session is REQUIRED only if V did not authenticate with CRED_V in the TLS handshake with W.

The relationship between V and W is long-lived.  HTTP/1.1 and higher support persistent connections and SHOULD be used in order to reduce overhead if a flood of new devices need to be onboarded.  Support for TLS session resumptions tickets {{RFC9846, Section 2.2}} is appropriate for longer term associations.
While a policy for renewal of the TLS connection should be applied, it is out of the scope of this document.

## Scheme "coaps"
In case the scheme indicates "coaps", V MUST perform a DTLS handshake {{RFC9147}} with W and access the resources defined in {{uris}} using CoAP.
The normative requirements in {{scheme-https}} on performing the DTLS handshake and LAKE session remain the same, except that TLS is replaced with DTLS.
As in {{scheme-https}}, it is RECOMMENDED to allow reuse of the DTLS session.

## Schemes "coap" and "coap+tcp"
In case the scheme indicates "coap" or "coap+tcp" {{RFC8323}}, V MUST perform a LAKE session with W, as specified in {{Appendix A of RFC9528}} and access the resources defined in {{uris}} using OSCORE {{RFC8613}} and CoAP.
The authentication credential used by V in this LAKE session MUST be CRED_V.
As in {{scheme-https}}, it is RECOMMENDED to allow reuse of the LAKE session.

## URIs {#uris}

The URIs defined below are valid for both HTTP and CoAP.
W MUST support the use of the path prefix "/.well-known/", as defined in {{RFC8615}}, and the registered name "lake-authz" (see {{iana-wk}}).
A valid URI in case of HTTP thus begins with

* "https://www.example.com/.well-known/lake-authz"

In case of CoAP with DTLS:

* "coaps://example.com/.well-known/lake-authz"

In case of LAKE and OSCORE:

* "coap://example.com/.well-known/lake-authz"
* "coap+tcp://example.com/.well-known/lake-authz"

Each operation specified in the following is indicated by a path-suffix.

### Voucher Request (/voucherrequest) {#rest-voucher-request}

To request a voucher, V MUST issue a request such that:

* Request method is POST
* Payload is the serialization of the Voucher Request object, as specified in {{voucher_request}}.
* Content-Format (Content-Type) is set to "application/lake-authz-voucherrequest+cbor"

In case of successful processing at W, W MUST issue a response such that:

* Status code is 200 OK if using HTTP, or 2.04 Changed if using CoAP
* Payload is the serialized Voucher Response object, as specified in {{voucher_response}}
* Content-Format (Content-Type) is set to "application/lake-authz-voucherresponse+cbor"

In case of error, two cases should be considered:

* Voucher Request processing fails. In this case, W MUST reply with 400 Bad Request if using HTTP, or 4.00 if using CoAP.
* U is not authorized: this happens if W is able to process the Voucher Request, but the access policies forbid authorization. For example, the policy could enforce enrollment to a restricted list of identities, within a delimited time window, via a specific V, etc. In this case, W MUST reply with a 403 Forbidden code if using HTTP, or 4.03 if using CoAP; the payload is the serialized error_content object, with Content-Format (Content-Type) set to "application/lake-authz-vouchererror+cbor". V processes the payload as specified in {{err-handling}}.

# Security Considerations  {#sec-cons}

This specification builds on and reuses many of the security constructions of LAKE, e.g., shared secret calculation and key derivation.
The security considerations of LAKE {{RFC9528}} apply with modifications discussed here.
These considerations apply to the regular flow.
For considerations about the reverse flow, see {{reverse-u-responder}}.

The Voucher_Info and Voucher structs are sent over authenticated channels that are confidentiality and integrity protected between U and V, i.e., in LAKE fields EAD_3 and EAD_4.
While the protocol reuses several components of LAKE, it does not reuse keys from LAKE (such as the ephemeral key G_X when using DH) to protect the fields Voucher_Info and Voucher.
Reuse of G_X is avoided since ephemeral keys are expected to be used only once.
Similarly, when the LAKE key exchange algorithm is a KEM, a fresh encapsulation is performed for each session.

The protocol is compatible with the currently standardized Diffie-Hellman shared secret derivation of LAKE.
Considering cryptographic recommendations by government agencies and the industry, the protocol is also compatible with post-quantum cryptography primitives for deriving a shared secret, namely via the EK_CT field which can contain a KEM ciphertext according to the selected cipher suite.
Post-quantum KEMs that could be used in LAKE are currently under standardization in COSE {{I-D.ietf-jose-pqc-kem}}.

LAKE provides identity protection of the Initiator, here the device.
In Authorization over LAKE, the device U shares its identity with an authenticated V, albeit before knowing (via the Voucher received from W) whether U is authorized to interact with V.

V may rely on W for lookup of CRED_U from ID_CRED_U, or this credential lookup function may be separate from the authorization function of W, see {{V_3}}.
The trust model used here is that U reveals its identity to any V, before knowing if the authorization flow will be successfully completed.
In onboarding use cases, U MAY choose to use an onboarding-only identity, whereas future operational communications can use a different identity under the already established secure channel.

In the regular flow, LAKE message_4 is mandatory if it carries the Voucher.
Implementations MUST NOT omit message_4 when vouchers in message_4 are in use.

# IANA Considerations  {#iana}

This document has the following actions for IANA.

## EDHOC External Authorization Data Registry {#iana-ead}

IANA has registered the following entries in the "EDHOC External Authorization Data" registry under the group name "Ephemeral Diffie-Hellman Over COSE (EDHOC)".

| Name | Label | Description | Reference |
| Voucher_Info | TBD1 | Voucher_Info structure (a byte string), prepared by the Device (U). | \[\[this document\]\] |
| Voucher | TBD2 | Voucher structure (a byte string), prepared by the Enrollment Server (W). | \[\[this document\]\] |
{: #ead-table title="Addition to the EDHOC EAD registry" cols="r l l l"}

Note for IANA reviewers: the preferred value range is 0-23 (Standards Action with Expert Review).

## EDHOC Error Codes Registry {#iana-error}

IANA has registered the following entry in the "EDHOC Error Codes" registry under the group name "Ephemeral Diffie-Hellman Over COSE (EDHOC)".

| ERR_CODE | ERR_INFO Type | Description | Change Controller | Reference |
| TBD3 | error_content | Access denied | IETF | [[this document]] |
{: #error-table title="Addition to the EDHOC Error Codes registry" cols="r l l l l"}

Note for IANA reviewers: the preferred value range is -24 to 23 (Standards Action).

## The Well-Known URI Registry {#iana-wk}

IANA has registered the following entry in the "Well-Known URIs" registry, using the template from {{RFC8615}}:

* URI suffix: lake-authz
* Change controller: IETF
* Specification document: \[\[this document\]\]
* Status: permanent
* Related information: None

## Voucher Response Parameters Registry {#iana-vres}

IANA has created a new registry under the registry group "Ephemeral Diffie-Hellman Over COSE (EDHOC)" as follows:

Registry Name: Voucher Response Parameters

Reference: \[\[this document\]\]

The columns of the registry are Name, Label, CBOR Type, Description, Change Controller, and Reference, where Label is an integer and the other columns are text strings.
The initial contents of the registry are shown in {{vres-table}}.
For registrations made by IETF documents, the IETF is listed as Change Controller.

| Name | Label | CBOR Type | Description | Change Controller | Reference |
| Voucher | 1 | bstr | Voucher, prepared by the Enrollment Server (W) | IETF | \[\[this document\]\] |
| CRED_U | 2 | bstr | Authentication credential of the Device (U) | IETF | \[\[this document\]\] |
{: #vres-table title="Voucher Response Parameters" cols="l r l l l l"}

| Range | Registration Procedures |
| -65536 to -25 | Specification Required |
| -24 to 23 | Standards Action with Expert Review |
| 24 to 65535 | Specification Required |
{: #vres-procedures title="Registration Procedures for Voucher Response Parameters" cols="l l"}

Expert reviewers should take into consideration the guidelines in {{Section 10.11 of RFC9528}}.

## Media Types Registry

IANA has added the media types "application/lake-authz-voucherrequest+cbor", "application/lake-authz-voucherresponse+cbor", and "application/lake-authz-vouchererror+cbor" to the "Media Types" registry.

### application/lake-authz-voucherrequest+cbor Media Type Registration

* Type name: application
* Subtype name: lake-authz-voucherrequest+cbor
* Required parameters: N/A
* Optional parameters: N/A
* Encoding considerations: binary (CBOR)
* Security considerations: See {{sec-cons}} of this document.
* Interoperability considerations: N/A
* Published specification: \[\[this document\]\] (this document)
* Applications that use this media type: To be identified
* Fragment identifier considerations: N/A
* Additional information:
    * Magic number(s): N/A
    * File extension(s): N/A
    * Macintosh file type code(s): N/A
* Person & email address to contact for further information: IETF LAKE Working Group (lake@ietf.org)
* Intended usage: COMMON
* Restrictions on usage: N/A
* Author: LAKE WG
* Change Controller: IETF

### application/lake-authz-voucherresponse+cbor Media Type Registration

* Type name: application
* Subtype name: lake-authz-voucherresponse+cbor
* Required parameters: N/A
* Optional parameters: N/A
* Encoding considerations: binary (CBOR)
* Security considerations: See {{sec-cons}} of this document.
* Interoperability considerations: N/A
* Published specification: \[\[this document\]\] (this document)
* Applications that use this media type: To be identified
* Fragment identifier considerations: N/A
* Additional information:
    * Magic number(s): N/A
    * File extension(s): N/A
    * Macintosh file type code(s): N/A
* Person & email address to contact for further information: IETF LAKE Working Group (lake@ietf.org)
* Intended usage: COMMON
* Restrictions on usage: N/A
* Author: LAKE WG
* Change Controller: IETF

### application/lake-authz-vouchererror+cbor Media Type Registration

* Type name: application
* Subtype name: lake-authz-vouchererror+cbor
* Required parameters: N/A
* Optional parameters: N/A
* Encoding considerations: binary (CBOR)
* Security considerations: See {{sec-cons}} of this document.
* Interoperability considerations: N/A
* Published specification: \[\[this document\]\] (this document)
* Applications that use this media type: To be identified
* Fragment identifier considerations: N/A
* Additional information:
    * Magic number(s): N/A
    * File extension(s): N/A
    * Macintosh file type code(s): N/A
* Person & email address to contact for further information: IETF LAKE Working Group (lake@ietf.org)
* Intended usage: COMMON
* Restrictions on usage: N/A
* Author: LAKE WG
* Change Controller: IETF

## CoAP Content-Formats Registry

IANA has added the following Content-Format numbers in the "CoAP Content-Formats" registry under the registry group "Constrained RESTful Environments (CoRE) Parameters".

| Content Type | Content Coding | ID | Reference |
| application/lake-authz-voucherrequest+cbor | - | TBD5 | \[\[this document\]\] |
| application/lake-authz-voucherresponse+cbor | - | TBD6 | \[\[this document\]\] |
| application/lake-authz-vouchererror+cbor | - | TBD7 | \[\[this document\]\] |
{: #coap-content-formats title="Addition to the CoAP Content-Formats registry" cols="l l l l"}

Note for IANA reviewers: the preferred value range is 0-255 (Expert Review).

--- back

# Optimization Strategies {#optimization-strat}

When the protocol is used for zero-touch enrollment of IoT devices, U may have little to no knowledge about Vs that are available in its vicinity.
This may lead to situations where U retries several times at different Vs until it finds one that works.
This section presents two optimization strategies and different approaches to implement it.
These strategies were developed to address scenarios where Vs are radio gateways to which U wants to enroll, but may also be applicable to other use cases.

## Using LAKE Application Profiles {#app-profile}

This section provides an example of how support for this protocol can be advertised using LAKE application profiles (see {{Section 3.9 of RFC9528}}).

The specification at {{I-D.ietf-lake-app-profiles}} defines mechanisms to describe and distribute parameters regarding the supported capabilities of LAKE peers.
Specifically, {{Section 5 of I-D.ietf-lake-app-profiles}} describes how LAKE peers can advertise supported profiles by using fields EAD_1 and EAD_2 in LAKE message_1 and message_2, respectively.

Since the regular flow uses message_3 and message_4, peers can advertise support for this protocol, and refrain from attempting the protocol in case one does not support it.
In the case of the reverse flow, V can advertise a profile in message_1, while the protocol happens in message_2 and message_3.

For example, to advertise support for this protocol in the regular flow, U prepares EAD_1 containing an item where ead_label = -TBD_EAD_LABEL and ead_value encodes a profile_id_with_eads, containing the following value:

~~~~~~~~~~~
<<
   true,                                   / advertise_flag /
   [e'APP-PROF-MINIMAL-CS-2', TBD1, TBD2]  / profile_id_with_eads /
>>
~~~~~~~~~~~

Where:

* true indicates that U expects an analogous advertisement from V in EAD_2, see {{Section 5.1 of I-D.ietf-lake-app-profiles}}
* APP-PROF-MINIMAL-CS-2 corresponds to a well-known LAKE application profile (Method 3; Cipher Suite 2; CCS; kid), see {{Section 8 of I-D.ietf-lake-app-profiles}}
* TBD1 and TBD2 correspond to the EAD labels registered in this document, see {{iana}}

In the reply, V prepares EAD_2 containing an item where ead_label = -TBD_EAD_LABEL and ead_value encodes a profile_id_with_eads, containing the following value:

~~~~~~~~~~~
<<
   [e'APP-PROF-EXTENSIVE', TBD1, TBD2]  / profile_id_with_eads /
>>
~~~~~~~~~~~

Where APP-PROF-EXTENSIVE corresponds to a well-known LAKE application profile, see {{Section 8 of I-D.ietf-lake-app-profiles}}.

Note to RFC Editor: Please replace all occurrences of TBD_EAD_LABEL with the value assigned by IANA to the "Supported LAKE application profiles" entry in the "EDHOC External Authorization Data" registry, as requested in {{Section 11.5 of I-D.ietf-lake-app-profiles}}.
Please remove this note before publication.

## V advertises support for Authorization over LAKE {#strat-advertise}

In this strategy, V shares some information (V_INFO) with a potential U, that can help it decide whether to try to enroll with that V.

The exact contents of the V_INFO structure, as well as the mechanism used to transport it, will depend on the underlying communication technology and also on application needs.
For example, V_INFO may state that:

- V implements Authorization over LAKE -- similarly to how EAPOL {{IEEE802.1X}} frames state support for IEEE 802.1X.

- V is part of a certain domain -- similarly to how Eduroam {{RFC7593}} is used in the SSID field of IEEE 802.11 packets

V_INFO can be sent over a network beacon (see {{adv-beacon}}), which may require technology specific profiling, e.g., the IEEE 802.15.4 enhanced beacon may be extended according to {{RFC8137}}.
Alternatively, V_INFO can be sent as part of an EAD field, as shown in {{adv-ead1}}.

As a guideline for implementers, this document defines the following field that can be included in a V_INFO structure:

~~~~~~~~~~~ cddl
DOMAIN_ID: bstr
~~~~~~~~~~~

The DOMAIN_ID field identifies the domain to which V belongs to, for example an URL or UUID.

Below are three examples of how the advertisement strategy may be applied according to different application needs.
The examples include sending V_INFO in network beacons, as part of EAD_1 in reverse message flow, or as part of a periodic CoAP message sent over multicast.
The advantages, costs, and security impacts of each approach are also discussed.

### V_INFO in network beacons {#adv-beacon}

This approach allows carrying V_INFO in beacons sent over the network layer, as shown in {{fig-adv-beacon}}.
It requires that the network layer offers a mechanism to configure its beacon packets.
Depending on the network type, a solicitation packet may also be needed, as is the case of non-beaconed IEEE 802.15.4 and BLE with GATT.

~~~~~~~~~~~ aasvg
+-------+--------+                          +-------+--------+
| Init  | Client |                          | Resp  | Server |
+-------+--------+                          +----------------+
|       U        |                          |       V        |
+----------------+                          +----------------+
        |                                           |
        + - - - - - - - - - - - - - - - - - - - - ->|
        |      Optional network solicitation        |
        |                                           |
        |<------------------------------------------+
        |  Network advertisement (contains V_INFO)  |
        |                                           |
        |                                           |
        |              LAKE message_1               |
        +------------------------------------------>|
        |                                           |
        |              LAKE message_2               |
        +<------------------------------------------|
        |                                           |
        |              LAKE message_3               |
        +------------------------------------------>|
        |        (EAD_3 = Voucher_Info)             |
        |                                           |

           ( ... protocol continues normally ... )
~~~~~~~~~~~
{: #fig-adv-beacon title="Advertising Authorization over LAKE using V_INFO in network-layer beacons." artwork-align="center"}

This strategy can be used, for example, in IEEE 802.15.4, where an Enhanced Beacon {{IEEE802.15.4}} can be used to transmit V_INFO.
Specifically, a new information element for carrying V_INFO can be defined according to {{RFC8137}}.

This approach has the advantage of requiring minimal changes to the regular protocol as presented in {{protocol-overview}}, i.e., it does not require using the reverse flow.
It requires, however, some profiling of the lower layer beacons.

### V_INFO in EAD_1 {#adv-ead1}

The reverse flow (see {{reverse-u-responder}}) allows implementing advertising where U first sends a trigger packet, in the format of a CoAP request that is broadcasted to the network.
When a suitable V receives the solicitation, if it implements this protocol, it should respond with a LAKE message_1 whose EAD_1 has value V_INFO (see {{strat-advertise}}).

~~~~~~~~~~~ aasvg
+-------+--------+                +-------+--------+
| Resp  | Client |                | Init  | Server |
+-------+--------+                +----------------+
|       U        |                |       V        |
+----------------+                +----------------+
        |                                 |
        +-------------------------------->|
        |   CoAP discovery/solicitation   |
        |                                 |
        |         LAKE message_1          |
        +<--------------------------------|
        |       (?EAD_1 = V_INFO)         |
        |                                 |

     ( ... reverse flow continues normally ... )
~~~~~~~~~~~
{: #fig-adv-ead1 title="Advertising Authorization over LAKE using V_INFO in EAD_1, employing the reverse flow with U as Responder." artwork-align="center"}

Note that V will only reply if it supports this protocol.
V_INFO can be structured to contain only an optional domain identifier:

~~~ cddl
V_INFO = (
  ?DOMAIN_ID: bstr,
)
~~~

This approach enables a simple filtering mechanism, where only Vs that support this protocol will reply.
In addition, it may not require layer-two profiling (in case the network allows transporting data before authorization).

### V_INFO in a CoAP Message over Multicast {#adv-coap-mult}

In this approach, V periodically sends a CoAP request message over multicast conveying V_INFO as its payload, see {{fig-adv-coap-mult}}.
Upon receiving one or more CoAP messages and processing V_INFO, U can decide whether or not to initiate the protocol with a given V.
Next, U can act as Initiator and start a LAKE session with V by transporting LAKE messages over CoAP (see {{Appendix A.2 of RFC9528}}).
When doing so, the application can either keep U acting as a server and thus employ the LAKE reverse message flow, or implement a CoAP client and thus employ the LAKE forward message flow.
The latter builds on the assumption that V also implements a CoAP server.

~~~~~~~~~~~ aasvg
+--------+---------+                        +--------+---------+
|  Init  | Cli/Ser |                        |  Resp  | Cli/Ser |
+--------+---------+                        +------------------+
|        U         |                        |        V         |
+------------------+                        +------------------+
         |                                           |
         |         POST /authz-advertisement         |
         |<------------------------------------------+
         |     CoAP multicast (contains V_INFO)      |
         |                                           |
         |              LAKE message_1               |
         +------------------------------------------>|
         |                                           |
         |              LAKE message_2               |
         +<------------------------------------------|
         |                                           |
         |              LAKE message_3               |
         +------------------------------------------>|
         |        (EAD_3 = Voucher_Info)             |
         |                                           |

            ( ... protocol continues normally ... )

~~~~~~~~~~~
{: #fig-adv-coap-mult title="Advertising Authorization over LAKE using the network layer." artwork-align="center"}

The V_INFO structure is sent as part of the CoAP payload.
It is encoded as a CBOR sequence:

~~~ cddl
V_INFO = (
  ?DOMAIN_ID: bstr,
)
~~~

In this approach, the periodic multicast may have resource usage impacts in the network.

# Examples of protocol execution {#examples}
This section presents high level examples of the protocol execution.

Note: the examples below include samples of access policies used by W. These are provided for the sake of completeness only, since the authorization mechanism used by W is out of scope in this document.

## Minimal {#example_minimal}
This is a simple example that demonstrates a successful execution of the protocol.

Premises:

- device u1 has identity ID_CRED_U = key id = 14
- device u1 requires a Voucher, and therefore sends the Voucher_Info EAD item as critical, i.e., with ead_label = -TBD1, see {{voucher_info}}
- the access policy in W specifies, via a list of identities, that device u1 can enroll via any domain authenticator, i.e., the list contains ID_CRED_U = 14.
In this case, the policy only specifies a restriction in terms of U, effectively allowing enrollment via any V.

Execution:

1. device u1 discovers a gateway (v1) and tries to enroll
2. gateway v1 identifies the zero-touch join attempt by checking that the label of the EAD item in EAD_3 is -TBD1, and prepares a Voucher Request using the information contained in the value of the EAD item
3. upon receiving the request, W obtains ID_CRED_U = 14, authorizes the access, and replies with Voucher Response

## Wrong gateway {#example_wrong_gateway}
In this example, a device u1 tries to enroll a domain via gateway v1, but W denies the request because the pairing (u1, v1) is not configured in its access policies.

This example also illustrates how the REJECT_INFO field of the LAKE error Access Denied could be used, in this case to suggest that the device should select another gateway for the join procedure.

Premises:

- devices and gateways communicate via Bluetooth Low Energy (BLE), therefore their network identifiers are MAC addresses (EUI-48)
- device u1 has ID_CRED_U = key id = 14
- there are 3 gateways in the radio range of u1:
  - v1 with MAC address = A2-A1-88-EE-97-75
  - v2 with MAC address = 28-0F-70-84-51-E4
  - v3 with MAC address = 39-63-C9-D0-5C-62
- the access policy in W specifies, via a mapping of shape (ID_CRED_U; MAC1, MAC2, ...) that device u1 can only join via gateway v3, i.e., the mapping is: (14; 39-63-C9-D0-5C-62)
- W is able to map the PoP key of the gateways to their respective MAC addresses

Execution:

1. device u1 tries to join via gateway v1, which forwards the request to W
2. W determines that MAC address A2-A1-88-EE-97-75 is not in the access policy mapping, and replies with an error. The error_content has REJECT_TYPE = 1, and the plaintext OPAQUE_INFO (used to compute the encrypted REJECT_INFO) specifies a list of suggested gateways = \[h'3963C9D05C62'\]. The single element in the list is the 6-byte MAC address of v3, serialized as a bstr.
3. gateway v1 assembles a LAKE error "Access Denied" with error_content, and sends it to u1
4. device u1 processes the error, decrypts REJECT_INFO, and retries the protocol via gateway v3


# Acknowledgments
{: numbered="no"}

The authors sincerely thank {{{Aurelio Schellenbaum}}} for his contribution in the initial phase of this work, and Marco Tiloca for extensively reviewing the document.
We also thank Christian Amsüss for his active participation in discussions that led to improvements in the document.

Work on this document has in part been supported by the Horizon Europe Framework Programme project OpenSwarm (grant agreement No. 101093046).

--- fluff

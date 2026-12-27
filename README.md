# ClusterFuck CLM

Open source certificate lifecycle management: one place to see every
certificate, where it is really being served, who owns it and when it ends.

**Status: early.** The foundation works: inventory, import, hostname checks,
scanners for internal networks, teams, roles and an audit log, plus HydrantID, DigiCert, Let's Encrypt, Akamai,
Cloudflare, Netlify, AWS, Google Cloud, Tencent Cloud, NS1 and Palo Alto Networks integrations, and a watch on the
public Certificate Transparency logs. It can request and
renew certificates from HydrantID, DigiCert and Let's Encrypt, and install the renewed
ones on Akamai and on Palo Alto Networks firewalls. Everything else is read-only.

## Try it

You need Docker.

```sh
docker compose up --build --detach
docker compose logs clm   # shows the generated admin password on first start
```

Open <http://localhost:8080> and sign in as `admin`. Add some hostnames,
connect a CA, or import PEM files you already have. To choose the first password yourself, put
`CLM_ADMIN_PASSWORD=...` (12 characters or more) in a `.env` file before the
first start.

## Run it with Portainer

Every change to `main` that passes the tests is published for amd64 and arm64 as
`ghcr.io/pheerlessliter/clusterfuck-clm`. In Portainer, add a stack:

1. Choose **Repository**, with this repository's address, the reference
   `refs/heads/main` and the compose path `compose.portainer.yaml`.
2. Turn on **GitOps updates** with **Polling**, every 5 minutes, and turn on both
   **Re-pull image** and **Force redeployment**. The second is needed because the image
   is ready some minutes after the commit. Containers restart only when an image
   changed.
3. Add the environment variable `CLM_DB_PASSWORD`, a long random password. It cannot be
   changed here after the first start. The others are optional:

| Variable | Default | Meaning |
| --- | --- | --- |
| `CLM_ADMIN_PASSWORD` | generated | As under [Settings](#settings). If generated, it is in the log of the `clm` container |
| `CLM_PORT` | `8080` | Port to open on the Docker host |
| `CLM_PUBLIC_URL` | | As under [Settings](#settings). With an `https://` address, signing in works only over HTTPS |
| `CLM_TAG` | `main` | `main` for the newest build, `0.1` for the newest 0.1 build, or one exact build, such as `0.1.0` |

`CLM_CHECK_INTERVAL`, `CLM_SYNC_INTERVAL`, `CLM_DNS_SERVER` and `CLM_CA_REPORTS` work too.

Then open `http://<docker host>:8080`. That is plain HTTP, open to everyone who can
reach the host, so put a reverse proxy with HTTPS in front before you enter real
credentials. The bottom of each page shows which version is running.

The database is updated when a new image starts, and going back to an older image does
not undo that. Before testing with data you want to keep, back up both volumes: `db`,
and `data`, which holds the master key.

## How it thinks

- **One certificate is one record**, identified by its SHA-256 fingerprint. A
  scan and an import that find the same certificate add to that record. The one exception
  is a certificate that a platform only describes; see [Integrations](#integrations).
- **Certificates for exactly the same names are shown together.** Cloudflare, for example,
  serves an ECDSA and an RSA certificate side by side, and the public logs also have every
  earlier renewal. Each keeps its own record, because they have different keys and can end or
  be revoked separately. The row of a group opens to show them, and sums up those that are
  served, with the first one to end. For each certificate you see how many
  sources see it live: hostname checks, each scanner and each platform. A CA, an import or a
  public log only shows that it exists.
- **Each certificate has a map**: who issued it and what found it on the left, and everywhere
  it is served on the right, by platform and with trouble first. After a renewal, it also
  shows the places that still serve the older certificate, so you can see what is left to do.
- **Revoked certificates are out of the way** unless something still serves them. The
  Revoked view on the Certificates page has them all.
- **Hostname checks look at what is served.** Each connects like a browser,
  then asks for ECDSA and RSA certificates separately, and reports anything a
  browser would object to. A failed connection never marks a certificate as gone.
- **A replaced certificate that is still being served stays visible**, so a
  renewal that was never deployed cannot hide.
- **Imported private keys are refused.** The only keys stored are those made here
  for a new certificate, encrypted with the master key.

## Integrations

| System | What it brings in |
| --- | --- |
| HydrantID | Issued certificates, revocations, and when each domain validation ends |
| DigiCert | The same from CertCentral, for server certificates |
| Let's Encrypt, or another CA with ACME | Nothing by itself. It issues the certificates that you request here |
| AWS Certificate Manager | Certificates in one account or a whole organization, what uses them, renewals that are stuck or need you, and which account hosts each Route 53 zone |
| Google Cloud | Certificates in Certificate Manager and the SSL certificates of Compute Engine, in one project or a whole organization, which load balancers use them, and renewals that are stuck or need you |
| Tencent Cloud SSL Certificates | Certificates in one account, what uses them, such as CDN, EdgeOne or a load balancer, and renewals that are stuck or need you |
| Akamai | Certificates on the production network, and renewals that are stuck or need you |
| Cloudflare SSL/TLS | Its own certificates and the ones you uploaded: what each edge certificate covers, when it ends, and renewals that are stuck or need you |
| Netlify | The same for sites with a custom domain |
| Palo Alto Networks | Certificates on a firewall or in the templates of a Panorama, and what uses them, such as a GlobalProtect portal or a decryption rule |
| Certificate Transparency | Every public certificate that any CA issued for the domains you list, even if nobody told you about it |
| Amazon Route 53 | Which DNS zones it hosts, in one account or a whole organization |
| Cloudflare DNS, IBM NS1 Connect, MarkMonitor DNS | Which DNS zones it hosts |

An admin connects a system on the Integrations page. Beside each name is the version
of the API that this server calls, if the system gives it one. The form lists the
permissions that each one needs, and sets how often it syncs: anything from every 5
minutes to every 30 days, or the default of every hour (every 6 hours for Certificate Transparency). Between syncs, a stuck renewal
or a new certificate there does not show here, so keep the platforms that serve your
certificates frequent. A failed sync is tried again after 10 minutes at most. Each one
adds to the same records that scans and imports use. Certificates that
ended more than 30 days before they were first seen are left out. Disconnecting
a system deletes its credentials and keeps the certificates it found.

Credentials are encrypted before they reach the database, with a key kept in
the file named by `CLM_MASTER_KEY_FILE`. **Back that file up, separately from the
database.** Without it, every integration's credentials must be entered again, and the
private keys that were made here are lost.

For HydrantID, create an API key for a user who can only read, unless you want to
request certificates too. The key sees the certificates that user sees.

For DigiCert, a View Only API key is enough to read. DigiCert does not say when an
order was revoked, so the date shown is when it was first seen here, and it does not
say here if only one certificate of an order was revoked.

AWS can be read in three ways:

- **One account, or a list of accounts.** With no account IDs, this reads the
  account that the credentials belong to. Other accounts need a role that these
  credentials can assume.
- **Every account in the organization, through a role.** The same role has to
  exist in every account; a CloudFormation StackSet can create it. The credentials
  must belong to the management account or a delegated administrator, and also
  need `organizations:ListAccounts`. Their own account needs no role.
- **The organization's ACM inventory.** This needs no role in the accounts, but
  does need an ACM plan (Essentials or Pro), with the inventory turned on. The
  credentials must belong to the management account or the inventory's delegated
  administrator. ACM does not share the certificates themselves this way, so they
  show under Locations and not in the inventory.

The role, or the user for a single account, needs only `acm:ListCertificates`,
`acm:DescribeCertificate` and `acm:GetCertificate`, and for DNS zones
`route53:ListHostedZones` and `route53:GetHostedZone`. The credentials also need
`sts:AssumeRole` on the roles. For the ACM inventory they need
`acm:GetInventoryConfiguration`, `acm:SearchInventory`,
`acm:ListInventoryRelatedResources` and `acm:ListInventoryUsages` instead. None
of these can change anything or read a private key. Writing validation records also
needs `route53:ListResourceRecordSets` and `route53:ChangeResourceRecordSets`. A
condition on `route53:ChangeResourceRecordSetsNormalizedRecordNames` can limit those
to names that start with `_acme-challenge.`.

Leave the access key blank to use the IAM role that the server runs with. If some
accounts cannot be read, the integration says which and why, and keeps what it
last saw there. Certificates that AWS stores but nothing uses are shown, but
never count as a problem.

Route 53 can be connected in two ways. AWS Certificate Manager reads the zones of its
accounts along with the certificates. Connect Amazon Route 53 by itself if the zones are in
other accounts, if the credentials for DNS should not see certificates or the other way
around, or if you read the ACM inventory, which has no zones. It takes one account, a list,
or the whole organization through a role, and needs only the `route53:` permissions above,
with `sts:AssumeRole` and `organizations:ListAccounts` as described there. A zone that both
read shows once. To stop one of them from reading it, set DNS zones to Leave out in AWS
Certificate Manager.

For Google Cloud, create a service account and give it the roles Certificate Manager Viewer
(`roles/certificatemanager.viewer`) and Compute Network Viewer (`roles/compute.networkViewer`).
Neither can change anything or read a private key. For a narrower custom role, the form lists
the exact permissions.

- **What it covers follows from where the roles are.** Give them on the organization or a
  folder and leave the project IDs blank to read every project in it, also new ones. Or give
  them on single projects.
- **Turn on two APIs** in the project of the service account: Cloud Resource Manager and
  Certificate Manager. In the other projects nothing has to be turned on; one that does not
  use an API has no certificates there.
- **A key can be avoided.** Leave it blank to use the identity that the server runs with in
  Google Cloud. Outside of it, set `GOOGLE_APPLICATION_CREDENTIALS` to the configuration file
  of workload identity federation.
- **"In use" means that a load balancer with an address uses it.** A certificate on a load
  balancer without an address, or in a certificate map that no load balancer uses, is shown
  but never counts as a problem.
- **It does not include** the certificates that App Engine, Cloud Run domain mappings, Cloud
  SQL and Firebase Hosting handle by themselves, or DNS zones.

Certificate Manager allows 300 requests a minute, so an organization with 500 projects takes
about two to four minutes.

For Tencent Cloud, make a CAM sub-user with programmatic access only, and give it a custom
policy with `ssl:DescribeCertificates`, `ssl:CreateCertificateBindResourceSyncTask`,
`ssl:DescribeCertificateBindResourceTaskResult` and
`ssl:DescribeCertificateBindResourceTaskDetail`. The second one starts a search for what uses
a certificate; none of them change anything. Avoid the preset `QcloudSSLReadOnlyAccess`: it
also covers `ssl:DescribeCertificateDetail`, whose answer has a field for the private key.
Because that is the only call that returns a certificate, Tencent Cloud's certificates are
described like those of Cloudflare, below. Accounts on tencentcloud.com and cloud.tencent.com are
separate, and each account is one integration. A renewed certificate that is ready while the
old one is still in use needs you, unless hosting is on there.

The Domains page shows where the DNS records of each domain live. The provider
comes from the domain's public nameservers, so it needs no integration, but the
server must be able to look up public names. If its own DNS server cannot, or
gives internal answers, set `CLM_DNS_SERVER`. Connecting Route 53, NS1, Cloudflare DNS or MarkMonitor adds the account
that hosts the zone. When several have a zone of the same name, it shows the one
whose nameservers are really in use.

**DNS zones**, on the same page, lists every zone in those systems and compares it with the public
DNS after each sync. *Undelegated* means that no nameservers are set for the name, so nobody
reaches the zone. *Hosted elsewhere* means that the name has nameservers of another system or
account, so this copy is not used. Private Route 53 zones and partial Cloudflare zones are left out.

For NS1, create an API key that can only view zones, unless you want it to write
validation records too.

For MarkMonitor, ask your account representative there for an API key, and enter it with the
username and password of a user who can only read. Its zones are only read, so a validation
record there is added by hand. This was made from MarkMonitor's API guide, which does not show
what the answers look like, and has not been tried with a real account yet. If MarkMonitor does
not say which nameservers a zone has, only names under `markmonitor.*` count as its own, so a
zone with nameservers under your own name can show as hosted elsewhere.

For Akamai, create an API client with access to CPS, and give the
contract IDs to watch. Akamai allows 35 CPS requests a minute per account, so
this stays under that: the first sync takes about a minute for every 24
certificates, and later ones only download what is new.

For Palo Alto Networks, create an administrator just for this, with a role that has the
XML API permissions Configuration and Operational Requests, and make an API key for it.
Connect Panorama for the firewalls that it manages, and each other firewall by itself. If
no CA that the server trusts issued the certificate of the management interface, enter its
SHA-256 fingerprint. The whole running configuration is read, but only certificates and
the names of what uses them are kept.

Cloudflare, Netlify and Tencent Cloud describe the certificates that they hold, but do not share them.
Those are in the inventory as "Reported by a platform", without a fingerprint or serial
number. Once the same certificate comes in from a CA, an import or a hostname check, the
two become one, so a certificate from HydrantID shows where Cloudflare serves it. They
count as the same if the names, the exact second they end and the kind of signature (ECDSA
or RSA) agree. If several certificates fit, such as after a reissue, nothing is guessed and
they stay apart. A description disappears when the platform no longer lists it.

Cloudflare is two integrations, because a partial zone has its certificates there and its
DNS somewhere else. Connect the ones you use; they can share a token.

For Cloudflare SSL/TLS, create an API token with Zone Read, and SSL and Certificates
Read. Under Zone Resources, choose All zones to cover every account that you can reach.
Zones that the token cannot read are named, and the rest is still kept up to date.
Attempts that Cloudflare gave up on are shown, but do not count as a problem if other
certificates in the zone cover the same names. For Cloudflare DNS, a token with Zone Read
is enough, unless you want it to write validation records too: that needs DNS Edit. For Netlify, create a personal access token. Netlify has no read-only
tokens, so use a user with as little access as possible.

For Certificate Transparency, enter the domains you care about, one on each line. Their
subdomains are included. CAs record every certificate that browsers should trust in public
logs, so this finds the ones that no other integration knows. It needs no account. The logs
themselves cannot be searched, so this uses the [Cert Spotter](https://sslmate.com/ct_search_api/)
service of SSLMate, which gets to see your list of domains.

- **It pairs up with everything else.** A certificate that is also in a connected CA, on a
  platform or behind a hostname is one record. Often the logs only have its precertificate,
  which has another fingerprint, so those are matched by serial number, public key and end.
  Until the certificate itself is found, such a record has no fingerprint and no PEM file.
- **It shows what was issued, not what is in use.** So a certificate that only the logs know
  raises no alert when it ends, unless a team owns it.
- **Searches are limited.** Without an API key, Cert Spotter allows only a few domains per
  hour. If the limit is reached, the integration says so and goes on by itself
  later. Each round only reads what is new. With a key, the limit depends on your plan.
- Private CAs do not log their certificates. Those that had already ended are left out, and a
  certificate that is revoked after it was found here is not noticed this way.

Removing a domain from the list, or disconnecting, also removes the certificates that nothing
else knows and no team owns.

## Scanners

Optional. A scanner is a small container that you run inside a network, to find out which
servers there use your certificates. Run one in each network segment that you want to search.
It asks this server for work and reports what it found, so the segment only has to allow
connections from the scanner to this server, not the other way round.

1. An admin adds it on the Scanners page: which addresses, which ports, how often, and how
   many connections to start each second.
2. That shows a stack to paste into Portainer, or to run with `docker compose`, with a token
   in it. [`compose.scanner.yaml`](compose.scanner.yaml) is the same, with the settings below.

| Variable | Default | Meaning |
| --- | --- | --- |
| `CLM_URL` | required | The address of this server, as seen from there. Use HTTPS, or others on the network can read the token |
| `CLM_SCANNER_TOKEN` | required | Shown when you add the scanner. Or put it in a file and set `CLM_SCANNER_TOKEN_FILE` |
| `CLM_EXTRA_CA_FILE` | | PEM file of private CAs to trust, if one of those issued the certificate of `CLM_URL` |

What it finds is under Locations, and on the page of each certificate. A certificate is matched
by its fingerprint, so one from a CA, an import or a platform shows the servers that use it.
Certificates that are new here are added, except self-signed ones. You can also add those, or
none. What is left out is still listed under Locations, but gets no alerts.

- It connects to each address and port and starts a TLS handshake, nothing more. It does not
  sign in or send data. Even so, ask whoever runs the network first: this can set off alarms.
- It asks without a hostname and with the name that the network's DNS has for the address. A server
  with many sites on one address can have more certificates than that. Add those as hostnames.
- Services that only switch to TLS later, such as SMTP on port 25 or PostgreSQL, are not found.
- Ports 9100 to 9107 are left out unless you list them one by one, because printers print what
  they receive there.
- If a firewall or proxy in between answers for every address, each of them shows up as a server
  with its certificate. Run the scanner on the other side of it.
- A server counts as gone after three complete scans in a row that did not find it.
- A scanner that restarts carries on where it was. You get an alert if one has not connected for
  6 hours.
- Its token can only fetch its own work and report on the addresses that it was given.

## Insights

The Insights page shows the health of the certificates that matter now, and lists what
is wrong and why. Replaced certificates do not count, nor do ended ones that nothing
serves, nor those without an owner that only the public logs know.

- **P-256 CAs.** From March 15, 2027, Chrome plans to stop trusting public CAs with
  P-256 keys. This finds the certificates whose chain needs one. Missing CA certificates
  are downloaded from the address in the certificate, unless that is in a private
  network. If a chain cannot be completed it shows as not known, never as healthy.
  Import the root of a private CA to complete the chains below it. What counts as public
  are the roots in the server's image, which can differ a little from Chrome's.
- **Automatic renewal.** A certificate counts as automatic if an automatic workflow here
  renews it, or if every platform that serves it does. A script on a server cannot be
  seen from here, so its certificates count as "nothing known to renew it". One number
  is kept per day, from the first start of this version.
- **CA reports.** Read once a day from Mozilla's public bug tracker, where CAs report
  their own mistakes. Nothing about your certificates is sent. The severity is worked out
  here from the labels of each report. Critical ones show on the Insights page for CAs
  that you connected or have certificates from, while they are open and for 90 days
  after. `CLM_CA_REPORTS=off` turns this off.

## Requests and renewals

Off until an admin sets **Request and renew certificates** to `on` for an
integration with a CA. For HydrantID, the API key must then belong to a user who
may request certificates. Let's Encrypt and other CAs with ACME need no key, unless
the CA gave you an external account key. Try Let's Encrypt with its staging CA first:
browsers do not trust its certificates, and mistakes there do not count against the
limits of the real one.

| What you do | Who has to approve |
| --- | --- |
| Request a new certificate for your own team | Nobody |
| Renew a certificate that your team owns | Nobody, unless its workflow wants a second person |
| Renew a certificate of another team | That team, or an operator |
| Renew a certificate that nobody owns | An operator |

Nobody can approve their own request, operators included. An admin can in an
emergency, with a reason that goes in the activity log and in an alert.

The private key is made here and only the owning team can download it, or you can
send your own signing request and keep the key. Keys are deleted 30 days after
their certificate ends.

Unless a new certificate is installed as described below, that is up to you, and the
old one keeps raising alerts while it is served.

If the connection breaks while a CA is answering, the request is marked as failed
and never repeated by itself that day, because the CA may have issued the certificate.
If it did, the next sync finds it and completes the request.

### DigiCert

You can order the OV and EV products of your account. The key then needs to be allowed
to order, and an order can cost money. DigiCert has an approval step of its own; the
integration's settings decide whether requests from here skip it.

A renewal first uses what is already paid for: while the order has more than 90 days
left, it is a reissue of that order, and the old certificate stays valid. After that it
is a new order with the same settings, because DigiCert allows that only in the last 90
days. If a reissue would have other names than the order, it is refused here, because
DigiCert would revoke the certificate in use within 72 hours.

Validate your domains and organization in CertCentral first. DV products are left out,
because each order of those needs a new proof. DigiCert also has an ACME service, which
you can try as another CA with ACME; that has not been tested yet.

### Proving that a domain is yours

Let's Encrypt and other CAs with ACME want to see a TXT record in the public DNS
before they issue. If the zone is in a connected Route 53, NS1 or Cloudflare account, and an
admin has set **Write validation records** to `on` there, all of it happens by
itself: the record is written, checked in the public DNS and removed afterwards.
Other values of the same record stay. Each change goes in the activity log.

For any other zone, the request shows the record to add, and carries on once it is
public. If `_acme-challenge` is an alias (a CNAME) for a name in another zone, the
record goes there. The CA cannot do this for IP addresses.

### Workflows

Every renewal takes the same steps. A workflow decides what happens at each, and the
Workflows page draws it. Admins edit them there, by choosing a step:

| Step | What you can choose |
| --- | --- |
| Start | When someone asks, or by itself: a number of days before the end, or once the certificate counts as expiring. That is the last third of its life, and at most 30 days |
| Approval | Only if your team does not own the certificate, or always by a second person |
| New certificate | Nothing. The CA of the current certificate makes it |
| Go-ahead | Ask before it goes live, or only if there is a warning |
| Go live | At any time, or only on some days and hours |

The owning team chooses the workflow of a certificate, or one for all its current
certificates at once. Admins can keep a workflow to themselves, for example to have
two people look at every change to your main hostname. Certificates without a choice
use the default workflow, which cannot start by itself.

Changes apply to renewals under way too. So if a certificate has to go live outside
its hours, choose another workflow for it. That takes 15 minutes at most.

### Installing on Akamai

Off until an admin sets **Install renewed certificates** to `on` for the Akamai
integration. Its API client then needs read and write access to CPS. This works for
third-party enrollments with one certificate. Those with both an RSA and an ECDSA
certificate still need a person, and so do new enrollments.

Renewing a certificate that such an enrollment serves then does all of this:

1. Akamai makes the key and a signing request. If it has not started a renewal by
   itself yet, it is asked to.
2. The CA issues the certificate, and it is uploaded to Akamai.
3. Someone from the owning team, or an operator, gives the go-ahead. If change
   management is on for the enrollment, the certificate is on the staging network by
   then. If it is off, the question comes before the upload.
4. The renewal is done once Akamai's production network serves the new certificate.

A workflow can leave out step 3, unless Akamai has a warning, or start all this as soon
as Akamai asks for a new certificate.

If something fails or you stop it, renewing again carries on from there. It does
not get a second certificate from the CA if the first one can still be used.

### Installing on Palo Alto Networks firewalls

Off until an admin sets **Install renewed certificates** to `on`, and enters which
administrator the API key belongs to. That one then also needs the XML API permissions
Commit, Import and Export. This works for the certificates of SSL/TLS service profiles,
which GlobalProtect and the management interface use:

1. The firewall makes a key and a signing request, for a new certificate whose name starts
   with `clm-`. The key never leaves the firewall.
2. The CA issues the certificate, and it is imported. Nothing uses it yet.
3. Someone from the owning team, or an operator, gives the go-ahead, unless the workflow
   leaves that out.
4. The profile gets the new certificate, and that is committed. If the commit fails, the
   profile gets the old one back. The old certificate stays on the firewall.

Only changes by that administrator are committed, so nobody else should work with the
account. These still need a person:

- Certificates in Panorama, because pushing a template also sends along what others have
  committed there.
- Certificates with more than four hostnames or four IP addresses, because a firewall
  [cannot ask for more](https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA1Ki000000TNebKAG).
- Certificates that decryption rules use directly, and keys in a hardware security module.

### Replacing many at once

For when a CA is about to revoke its certificates, or you are leaving it. Choose
**Replace many** on the Certificates page, then the issuers, and whether the new
certificates come from the same CA or from another connected one. The preview shows
how many that is, how many get installed from here, and what is left out and why.

- If your teams own everything in it, it starts right away. Otherwise one operator
  approves the whole batch. The usual rule holds: not the one who asked.
- It starts with three certificates and speeds up to twenty at once as they work.
  Those that end first go first.
- It pauses by itself if at least five fail and most do. Then resume it, or retry the
  failed ones.
- Whoever started it and operators can pause or stop it. Stopping leaves the
  certificates that have not started as they are.
- Certificates that go live on a platform still need their go-ahead. One click
  answers for all that ask the same and that you may answer for.
- A certificate counts as done when its replacement is there and nothing serves the
  old one. The ones you install yourself show as still served until then. If neither
  was ever seen in use, it says so instead of done, because someone has to check.

After a move, the new CA also does the later renewals. Alerts show a batch as one.

## Alerts

An admin adds Slack or any other webhook on the Integrations page. Every five
minutes, or as often as you set, each one gets a single message with what is new, what got worse, and what
is no longer a problem. It gets nothing when nothing changed.

| What | When |
| --- | --- |
| Certificates | 30, 14, 7, 3 and 1 days before they end, then when they end. Sooner than 30 days for short-lived ones. Also when one in use is revoked |
| Certificates that a platform renews by itself | Only when the renewal is stuck, or 14 days are left |
| Renewals from here | When one fails, needs approval or a go-ahead, or waits for the CA or a platform for more than a day |
| Domain validations | On the same days as certificates |
| Hostnames | When the certificate served is wrong, or two checks in a row cannot connect |
| Integrations | When a problem with syncing lasts for 6 hours |
| Scanners | After 6 hours without a connection |

Certificates that nothing uses, or that have been replaced, are left out. Set
`CLM_PUBLIC_URL` to get links in the messages.

For Slack, create an app with an
[incoming webhook](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/).

## Roles

| Role | Can do |
| --- | --- |
| Viewer | See everything except users and the activity log |
| Member | Also import, add hostnames, request certificates, and renew, approve or hand over what their teams own |
| Operator | Also request for any team, approve for any team, set the owner of any certificate, start a sync or a scan, and read the activity log |
| Admin | Also manage users, teams, integrations and scanners |

Finding or importing a certificate does not make you its owner. An operator
assigns the first owner, because owners can renew
certificates without asking.

## Single sign-on

Local accounts always work. To also let people sign in through Okta, or any other
OpenID Connect provider, register a web application there with the redirect
address `<CLM_PUBLIC_URL>/api/v1/session/sso/callback`, and set the `CLM_OIDC_`
settings below.

For Okta, assign the application to the people who may use this, and
[add a groups claim](https://developer.okta.com/docs/guides/customize-tokens-groups-claim/main)
that includes the groups you want to use. AD groups work once Okta imports them.
A custom authorization server may not know the `groups` scope. If so, set
`CLM_OIDC_SCOPES` to `openid profile email`.

On the Teams page, an admin sets which groups give a role, and which group
belongs to each team. Everyone else who signs in is a viewer. A change here works
at once. A change in the provider works from the person's next sign-in, which is
after 12 hours at most.

API tokens of someone who uses single sign-on stop working 30 days after their
last sign-in. For automation, create a local user instead. Keep one local admin,
in case the provider is down.

## API

The web UI only uses the public API, so anything it does can be scripted. The
contract is [`api/openapi.yaml`](api/openapi.yaml), also served at
`/api/v1/openapi.yaml`. Create a token on your account page, then:

```sh
curl -H "Authorization: Bearer $CLM_TOKEN" "http://localhost:8080/api/v1/certificates?status=expiring"
```

## Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `DATABASE_URL` | required | PostgreSQL 15 or newer |
| `PORT` | `8080` | Port to listen on |
| `CLM_PUBLIC_URL` | | The address people use. Set it to an `https://` address in production, which also restricts session cookies to HTTPS |
| `CLM_ADMIN_PASSWORD` | generated | Password for the first `admin` user. Ignored after that |
| `CLM_MASTER_KEY_FILE` | | File holding the key that encrypts integration credentials. Created if missing. Integrations need it |
| `CLM_OIDC_ISSUER` | | Turns on single sign-on. The issuer address, such as `https://example.okta.com`. Needs `CLM_PUBLIC_URL` and the next two |
| `CLM_OIDC_CLIENT_ID` | | From the provider |
| `CLM_OIDC_CLIENT_SECRET_FILE` | | File holding the client secret |
| `CLM_OIDC_NAME` | `single sign-on` | Name on the sign-in button, such as `Okta` |
| `CLM_OIDC_SCOPES` | `openid profile email groups` | What to ask the provider for |
| `CLM_OIDC_GROUPS_CLAIM` | `groups` | Claim that lists the person's groups |
| `CLM_SYNC_INTERVAL` | `1h` | Time between syncs of each integration that has no interval of its own. For Certificate Transparency it is at least 6 hours |
| `CLM_CHECK_INTERVAL` | `6h` | Time between checks of each hostname |
| `CLM_DNS_SERVER` | | Address and port of the DNS server to ask who hosts each domain, such as `192.0.2.53:53`. The default is the system's |
| `CLM_CA_REPORTS` | Mozilla's Bugzilla | Where to read [reports about CAs](#insights). `off` turns it off |
| `CLM_EXTRA_CA_FILE` | | PEM file of private CAs to trust, on top of the public ones |
| `CLM_SCAN_ALLOW_LOCAL` | `false` | Allow checks and scans of, and webhooks to, loopback and link-local addresses, and webhooks without HTTPS |

The server speaks plain HTTP. Put it behind a load balancer or reverse proxy
that handles HTTPS.

## Development

You need Go 1.27, Node 22 and a PostgreSQL server.

```sh
make            # generate code, build the UI, build bin/clm and bin/scanner
make test       # needs TEST_DATABASE_URL
cd web && npm run dev   # UI with live reload, against a server on :8080
```

Every change to `main` gets the next version by itself: 0.1.0, 0.1.1 and so on. To start
0.2.0, put `0.2` in the `VERSION` file.

To change the API, edit `api/openapi.yaml` and run `make generate`. Every
operation must say who may call it with `x-min-role`, or the server will not start.

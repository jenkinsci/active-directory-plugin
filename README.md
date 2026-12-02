Active Directory plugin for Jenkins
===================================

[![Build Status](https://ci.jenkins.io/buildStatus/icon?job=Plugins%2Factive-directory-plugin%2Fmaster)](https://ci.jenkins.io/job/Plugins/job/active-directory-plugin/job/master/)
[![Jenkins Plugin](https://img.shields.io/jenkins/plugin/v/active-directory.svg)](https://plugins.jenkins.io/active-directory/)
[![GitHub release](https://img.shields.io/github/release/jenkinsci/active-directory-plugin.svg?label=changelog)](https://github.com/jenkinsci/active-directory-plugin/releases/latest/)
[![Jenkins Plugin Installs](https://img.shields.io/jenkins/plugin/i/active-directory.svg?color=blue)](https://plugins.jenkins.io/active-directory/)


With this plugin, you can configure Jenkins to authenticate the username and the password through Active Directory. This plugin internally uses two very different implementations, depending on whether Jenkins is running on Windows or non-Windows and if you specify a domain.

-   If Jenkins is running on a Windows machine and you do not specify a domain, that machine must be a member of the domain you wish to authenticate against. Jenkins uses ADSI to figure out all the details, so no additional configuration is required.
-   If Jenkins is running on a non-Windows machine (or you specify one or more domains), then you need to tell Jenkins the name of Active Directory domain(s) to use. 
Jenkins then uses DNS SRV records and LDAP service of Active Directory to authenticate users.

Jenkins recognizes all the groups in Active Directory that the user belongs to, so you can use those to make authorization decisions (for example you can choose the matrix-based security as the authorization strategy and perhaps allow "Domain Admins" to administer Jenkins).

## Setup

Install Certs in Store

Update config.xml

Update jenkins.xml



## Active Directory Health Status

Since the version 2.5 the AD plugin adds a ManagementLink to report a Health Status about the Domain and Domain controllers. In order to correctly use this feature, you should be logged-in into the instance and the cache should be disabled. Then, you will get:

-   The Domain health
    -   DNS resolution
    -   Global Catalog
    -   Ldap Catalog
-   The Domain Controller Health
    -   If the user can login into the DC
    -   The Connection time
    -   The total time in the lookup process

![](docs/images/ad-managementLink-view.png)

## Fall-back user

-   Since the version 2.5 of the AD plugin, you can define a user to fall back in case there is a communication issue between Jenkins and the AD server.
-   On this way, this admin user can be used to continue administering Jenkins in case of communication issues, where usually you were following the link [Disable security](https://www.jenkins.io/doc/book/system-administration/security/#disabling-security). 
-   The password of this user is automatically synced with the Jenkins Internal Database by this feature. In order to configure this new feature you should enable \*Use Jenkins Internal Database\* in the AD configuration under Manage Jenkins → Configure Global Security and specify a SINGLE user by its username.

This feature DOES NOT synchronize users in the Active Directory server and the Jenkins Internal Database. It ONLY allows you to have a SINGLE fallback user who must be previously created in Jenkins side. In order to create this user, you can go to Manage Jenkins -> Configure Global Security -> Security Realm -> Jenkins’ own user database [enable Allow users to sign up]. This will allow you to create a new user with the password that you would like. After this, you can change again to use Active Directory as Security Realm and use the fall-back user. 

Another possibility is to execute the Groovy code below under Manage Jenkins -> Script console. This code will create the `admin` user into the Jenkins Internal Database with the password `mypassword`. **Don't forget to customize this user with the username/password that you would like.**

```
import hudson.security.HudsonPrivateSecurityRealm;

HudsonPrivateSecurityRealm hudsonPrivateSecurityRealm = new HudsonPrivateSecurityRealm(true, true, null);
hudsonPrivateSecurityRealm.createAccount("admin", "mypassword");
```

IMPORTANT: This fallback user will ONLY work under a `NamingException`, which includes `CommunicationException`. This means that it does not always fallback into the fallback user. It will only do it when there are problems when contacting the AD server.
  
![](docs/images/ad-internalJenkinsUser.png)


## Encryption support

From versions `2.26` (SECURITY-1389) the connection to the Active Directory server can be configured via the UI to require the use of TLS for the communications ("require TLS" option).

![](docs/images/requireTLS.png)

Prior to this change it was only configured by the now defunct `hudson.plugins.active_directory.ActiveDirectorySecurityRealm.forceLdaps` system property and this was not used for ADSI based setups. 
For new setups this defaults to on.
If you had previously been using the above property once you save the "Global Security" (`$JENKINS_URL/configureSecurity`) you can remove the system property.

*Note* : For upgrades from prior versions without the system property set, connections may still be performed with plain text (if using `Enable StartTls` and the `StartTLS` command fails, or the plugin is using ADSI), it is **Strongly** recommended that you enable the option.

### Configuring the trusted certificates

When using TLS for new installs the default will be to use the JVM trust store.

## ADSI mode flags (expert use only)

When using ADSI mode the plugin passes various flag options to the ADS interface. 
Different options are passed based on the "require TLS" flag with ADSI mode is handled slightly differently. 
There are various modes of operation that can be set to fine tune the behaviour, and different flags are needed for the searching of a user (when using the local computer account), and for validating a users' password.
The plugin will attempt to set these to versions that use Encryption, but depending on the AD server setup this may not be supported and the alternative of using Kerberos based encryption may be better.

[This microsoft document](https://docs.microsoft.com/en-gb/windows/win32/api/iads/ne-iads-ads_authentication_enum) explains the current flags and should the defaults not work they can be changed by setting the system properties `hudson.plugins.active_directory.ActiveDirectoryAuthenticationProvider.ADSI_FLAGS_OVERRIDE` and `hudson.plugins.active_directory.ActiveDirectoryAuthenticationProvider.ADSI_PASSWORDLESS_FLAGS_OVERRIDE` to the integer value corresponding to the flags that you wish to enable.
The values are listed in [this document](https://docs.microsoft.com/en-us/windows/win32/adschema/a-authenticationoptions) and extreme care must be taken to choose a set of values that does not compromise the security of the Jenkins instance.
`hudson.plugins.active_directory.ActiveDirectoryAuthenticationProvider.ADSI_FLAGS_OVERRIDE` is used for validate the username/password combination of users and `hudson.plugins.active_directory.ActiveDirectoryAuthenticationProvider.ADSI_PASSWORDLESS_FLAGS_OVERRIDE` is used when searching for a user or group with the Jenkins services' computer or service account.
If you have had to change these flags we would like to know (raise a Jira, and please include the flags you used and what version of Windows Server you are using so we can collate them and possibly improve this area if there is a common theme), conversely if we have no reports of them being changed the code could be removed to simplify things.


#### [SECURITY-251](https://www.jenkins.io/security/advisory/2017-03-20/#SECURITY-251) Active Directory Plugin did not verify certificate of AD server

From versions \< 2.3 the Active Directory Plugin did not verify certificates of the Active Directory server, thereby enabling Man-in-the-Middle attacks. From version 2.3 the plugin allows to choose between a secured option and continue trusting all the certificates.

In case there was an Active Directory configured previously on the instance after upgrading the plugin the following Administrative Monitor will appear.

![](docs/images/ad-tls-administrative-monitor.png)

To avoid this message to appear again in case you would like to continue trusting all the certificates, the only thing you need to do is to go to Manage Jenkins -\> Configure Global Security and hit the button saved. Then, the Administrative Monitor should not appear anymore as you acknowledge that you are fine by continuing on this TrustAllCertificates mode.

However, for security reasons the recommendation is to move to the secured option. This can be done on the Active Directory configuration under the Advanced button by selecting TLS configuration: JDK TrustStore. When this option is enabled notice that then in case your Active Directory server is using a self sign certificate, which usually is the case, you must then:

![](docs/images/ad-tls-selector.png)

1\. Export the certificate from your AD server  
2\. Create a custom keystore from the JVM keystore

For Unix:

    CUSTOM_KEYSTORE=$JENKINS_HOME/.keystore/
    mkdir -p $CUSTOM_KEYSTORE
    cp $JAVA_HOME/jre/lib/security/cacerts $CUSTOM_KEYSTORE

For Windows:

    CUSTOM_KEYSTORE=%JENKINS_HOME%\.keystore\
    md %CUSTOM_KEYSTORE%
    copy %JAVA_HOME%\jre\lib\security\cacerts %CUSTOM_KEYSTORE%

3\. Import your certificate

For Unix:

    $JAVA_HOME/bin/keytool -keystore $JENKINS_HOME/.keystore/cacerts \
      -import -alias <YOUR_ALIAS_HERE> -file <YOUR_CA_FILE>

For Windows:

    %JAVA_HOME%\bin\keytool -keystore %JENKINS_HOME%\.keystore\cacerts -import -alias <YOUR_ALIAS_HERE> -file <YOUR_CA_FILE>

4\. Add the certificate to the Jenkins startup parameters:

The following JAVA properties should be added depending on your OS:

For Unix:

    -Djavax.net.ssl.trustStore=$JENKINS_HOME/.keystore/cacerts \
    -Djavax.net.ssl.trustStorePassword=changeit

For Windows:

    -Djavax.net.ssl.trustStore=%JENKINS_HOME%\.keystore\cacerts
    -Djavax.net.ssl.trustStorePassword=changeit

5\. Follow section Securing access to Active Directory servers to enable LDAPS

Disaster recovery: In case that after all of this you cannot login anymore, you should enable the logging on the plugin to understand why it is failing. In case that after you enable the secured option you cannot login on the instance anymore, you might want to quickly fallback to the previous status specially on production environments. You can easily do this by going to $JENKINS\_HOME/config.xml and under the section \<securityRealm class="hudson.plugins.active_directory.ActiveDirectorySecurityRealm" revert the tlsConfiguration to the previous status. A restart is needed.

    <tlsConfiguration>TRUST_ALL_CERTIFICATES</tlsConfiguration>

## IMPORTANT Active Directory 2.0 - Better multi-domains support

The latest release of the Active Directory plugin provides you a better multi-domains support.

![](docs/images/ad-multi-domains.png)

Users running Active Directory plugin 1.49 might be locked in case they were using Multiple Domains with Multiple Domains Controllers - this is the side effect of fixing the possibility of locking an account when not using Domain Controllers by a simple password mistake. The problematic
[PR is here](https://github.com/jenkinsci/active-directory-plugin/pull/41).

In case this is the case and you are locked, you just need to go to $JENKINS\_HOME/config.xml and modify the \<servers\> section deleting the ones which are not a member of the corresponding domain.

    <securityRealm class="hudson.plugins.active_directory.ActiveDirectorySecurityRealm" plugin="active-directory@2.0">
        <domains>
          <hudson.plugins.active__directory.ActiveDirectoryDomain>
            <name>support-cloudbees-2.com</name>
            <servers>192.168.1.32:3268,192.168.1.33:3268</servers>
          </hudson.plugins.active__directory.ActiveDirectoryDomain>
          <hudson.plugins.active__directory.ActiveDirectoryDomain>
            <name>support-cloudbees.com</name>
            <servers>192.168.1.16:3268,192.168.1.17:3268</servers>
          </hudson.plugins.active__directory.ActiveDirectoryDomain>
        </domains>
        <bindName>bindUser</bindName>
        <bindPassword>dk5ISc2eOWTrub9YFUkfFzSsUvy061yV4/Udna+0Wa0=</bindPassword>
        <groupLookupStrategy>RECURSIVE</groupLookupStrategy>
        <removeIrrelevantGroups>false</removeIrrelevantGroups>
      </securityRealm>

A restart of the instance is needed after this.

#### Securing access to Active Directory servers

There are two possible options for securing access to Active Directory:

##### A.- LDAP + StartTLS (by default) 

Active Directory plugin performs [TLS upgrade](http://en.wikipedia.org/wiki/Lightweight_Directory_Access_Protocol#StartTLS) (StartTLS), it connects to domain controllers through insecure LDAP, then from within the LDAP protocol it "upgrades" the connection to use [TLS](https://en.wikipedia.org/wiki/Transport_Layer_Security), achieving the same degree of confidentiality and server authentication as LDAPS does.

As the server needs to have a valid X509 certificate for this to function, if the server fails to do TLS upgrade, the communication continues to happen over insecure LDAP. In other words, in the environment that the server supports this, it'll automatically use a properly secure connection. See [TechNet article](http://social.technet.microsoft.com/wiki/contents/articles/2980.ldap-over-ssl-ldaps-certificate.aspx) for how to install a certificate on your AD domain controllers to enable this feature.

To verify if the connection is upgraded or not, see [Logging](https://www.jenkins.io/doc/book/system-administration/viewing-logs/) and adds a logger to `hudson.plugins.active_directory.ActiveDirectorySecurityRealm` for FINE or above. Search for "TLS" in the log messages. 

##### B.- LDAPS

On the other hand, if you wish on using LDAPS, you should set:

-   System property `-Dhudson.plugins.active_directory.ActiveDirectorySecurityRealm.forceLdaps=true` as a startup parameter to force Jenkins to start a connection with LDAPS. 
-   Use secured port is defined 636 or 3269
    (`your.hostname.com\[\|:636\|:3269\]`)

 Note that
`-Dhudson.plugins.active_directory.ActiveDirectorySecurityRealm.forceLdaps=true` skips the default LDAP + TLS upgrade.

#### Override domain controllers

This plugin follows the standard lookup procedure to determine the list of candidate Active Directory domain controllers, and this should be sufficient for the normal circumstances. But if for some reasons it isn't, you can manually override and provide the list of domain controllers by specifying the "Domain controller" field in the advanced section with the value of the format "host:port,host:port,...". The port should normally be 3269 (for global catalog over SSL), 636 (LDAP over SSL), 3268 (for global catalog), or 389 (LDAP).

For historical reasons, the system property "hudson.plugins.active\_directory.ActiveDirectorySecurityRealm.domainControllers" for this purpose is still supported, but starting with 1.28, the configuration in the UI is preferred.

If you have multiple AD domains federated into a forest, be sure to use a [global catalog](https://technet.microsoft.com/en-us/library/cc728188%28v=ws.10%29.aspx), or else you will fail to find group memberships that are defined in other domains.

#### LDAP Referral Following

Starting with version 2.41.1, LDAP referral following is disabled by default for security reasons (SECURITY-3659). The plugin handles multi-domain environments by iterating over configured domain entries and using the Global Catalog, so referral following is not required for normal operation.

If you have an unusual configuration that requires LDAP referral following, you can re-enable it at your own risk by setting the system property:

    -Dhudson.plugins.active_directory.referral.ignore=false

Using the Global Catalog (port 3268 or 3269 for SSL) is strongly recommended for multi-domain forests, as it provides cross-domain lookups without relying on referrals.

#### Controlling `PartialResultException` (JENKINS-42687) Logging

If you have `WARNING` log messages referring to `JENKINS-42687` and want to silence them, then here is how you do it.

When LDAP referral following is disabled (`hudson.plugins.active_directory.referral.ignore=true`, the default), Active Directory servers may return unprocessed continuation references at the end of LDAP query enumerations, resulting in a `javax.naming.PartialResultException`. The plugin catches this exception and continues, but by default logs a `WARNING` with the full stack trace mentioning `JENKINS-42687`. Especially during Jenkins startup or cache warm-up, this can flood the logs with massive stack traces.

There are two places where this exception can be caught and logged:

1. **`parseMembers`** (`ActiveDirectoryUnixAuthenticationProvider`): while iterating over the groups of a user (`"JENKINS-42687 Might be more members for user <userDN>"`).
2. **`searchOne`** (`LDAPSearchBuilder`): while searching for a single user or group entry (`"JENKINS-42687 The user we are looking for might exist"`).

You can control or silence this logging via the following Java system properties (either as `-D` startup arguments or dynamically at runtime via *Manage Jenkins → Script Console*):

- `hudson.plugins.active_directory.partialResultException.logLevel` — Global fallback applied to both locations when a location-specific property is not set.
- `hudson.plugins.active_directory.partialResultException.parseMembers.logLevel` — Specific to `parseMembers` (overrides the global property).
- `hudson.plugins.active_directory.partialResultException.searchOne.logLevel` — Specific to `searchOne` (overrides the global property).

##### Supported Property Values (case-insensitive)

Property values use `_` as a separator and follow the formula **`<level>[_<traceLevel>][_<frequency>]`**, meaning that these formats are valid:
- `<level>`
- `<level>_<frequency>`
- `<level>_<traceLevel>`
- `<level>_<traceLevel>_<frequency>`

The format `<level>_<frequency>_<traceLevel>` is **invalid** and will default to `warn` with an additional error message, see below.

So only `<level>` is actually mandatory, and it defaults to `warn`, which preserves the old behavior of logging the exception with its stack trace as a `WARNING`.

| Part | Description | Valid values |
| :--- | :--- | :--- |
| **`<level>`** | Standard `java.util.logging` level for the exception message | `severe`, `warn`/`warning` *(default)*, `info`, `config`, `fine`, `finer`, `finest`, or `off` |
| **`<traceLevel>`** | **Optional** - Separate level for the stack trace | See above. No value means use the value set for **`<level>`**. |
| **`<frequency>`** | **Optional** - No value means always log, while `once` means you will only see this log message once, even if it happens again. | Use `once` to only log once. No value means **always** log this. |


##### Examples

| Value | Effect |
| :--- | :--- |
| `warn` *(default)* | Always logs message and stack trace at `WARNING`, every time it happens. |
| `warn_off_once` | Logs a single one-line `WARNING` summary (without stack trace) on the first occurrence at startup, then silences further logging of this problem. |
| `info_off_once` | Logs a single one-line `INFO` summary (without stack trace) on the first occurrence at startup, then silences further logging of this problem. |
| `warn_fine` | Always logs a one-line `WARNING` summary and logs the full stack trace at `FINE`, every time it happens. |
| `fine_off` | Logs a single one-line `FINE` summary (without stack trace), every time it happens, as there is no `_once` suffix. |
| `finer` | Always logs message and stack trace at `FINER`, every time it happens. |
| `off` | Completely silences the log entry. |

All **invalid** values will default to `warn` with an additional 
`ERROR` message about the config problem.

Example startup arguments to log a single one-line `INFO` message without stack trace at startup for both locations:

    -Dhudson.plugins.active_directory.partialResultException.logLevel=info_off_once

Example startup arguments to completely silence `parseMembers` while logging `searchOne` once without a stack trace:

    -Dhudson.plugins.active_directory.partialResultException.parseMembers.logLevel=off
    -Dhudson.plugins.active_directory.partialResultException.searchOne.logLevel=warn_off_once

#### Group Names

If you have added a group and it appears in the list with a red stop sign, Jenkins cannot find it. Remove it and investigate why.

If you are not sure what the notation for a group name is, try the following procedure:

1.  Grant full access to anonymous user (in case you have to reconfigure security having logged out)
2.  Configure the AD server, test it, and save the configuration
3.  Log in using the AD user. Click your name to see a page listing the groups you were found in
4.  Add the relevant groups found to the security matrix with appropriate permissions
5.  Do not forget to withdraw permissions from the anonymous user, taking into consideration the Overall:Read permission (hover over the column header for detail)

## Troubleshooting

### Create/Update a dedicated Logs Recorder

If you think you've configured everything correctly but still not being able to login (or any other problems), please enable [Logging](https://www.jenkins.io/doc/book/system-administration/viewing-logs/) and configure logging level for "hudson.plugins.active_directory" to ALL. Attempt a login and then file a ticket with the log output.

Also, it might be useful to enable:

    hudson.security = ALL
    jenkins.security = ALL
    org.acegisecurity.ldap = ALL
    org.acegisecurity.providers.ldap = ALL

### Use a tool like 'ldapsearch' to validate credentials and authentication settings

Take care to escape special character with \`\\\` in case it is necessary.

For TLS end-points:

    ldapsearch -LLL -H ldaps://<DOMAIN_NAME_> -M -b "<searchbase>" -D "<binddn>" -w "<passwd>" "(<userid>)"

For non-TLS end-points:

    ldapsearch -LLL -H ldap://<DOMAIN_NAME> -M -b "<searchbase>" -D "<binddn>" -w "<passwd>" "(<userid>)"

In case you don't want to show your password, you might want to use the command below instead - to be prompted for it.

    ldapsearch -LLL -H ldap://<DOMAIN_NAME> -M -b "<searchbase>" -D "<binddn>" -W "(<userid>)"

All these fields should match with the following fields in the AD plugin configuration:

![](docs/images/ad-simple-configuration.png)

-   \<DOMAIN\_NAME\> -\> Domain Name: support-cloudbees.com
-   \<searchbase\> -\> Organization Unit we want to look into. In the example, it is OU=Support, DC=support-cloudbees, DC=com
-   \<binddn\> -\> Bind DN. In the exaple, CN=felix, OU=Support, DC=support-cloudbees, DC=com
-   \<passwd\> -\> Bind Password
-   \<userid\> -\> User we want to look for. We can look for the managerDN itself or for a different user on the tree. In the example, this can be set-up for example to CN=felix, OU=Support, DC=support-cloudbees, DC=com.

### If using Domain controller check that all servers on the farm are working correctly

In case, we are using a Domain Controller like in the example below we might want to list all the AD servers in the farm by using:

    nslookup <DOMAIN_CONTROLLER>

![](docs/images/ad-domain-controller-configuration.png)

It might happen that one of the servers in the farm is incorrectly replicated and the ad-plugin is sticky with this one, so we might want to check with ldapsearch command or the Test button in the GUI that all the servers are working correctly trying to look for an user on the tree.

### If using Domain controller check that all servers on the farm are working correctly

You can check this by using:

    nslookup -q=SRV _ldap._tcp.<DOMAIN_NAME>

    nslookup -q=SRV _gc._tcp.<DOMAIN_NAME>

## Version History

See the [changelog](https://github.com/jenkinsci/active-directory-plugin/blob/master/CHANGELOG.md).

## Release Notes

See [Github Release](https://github.com/jenkinsci/active-directory-plugin/releases).

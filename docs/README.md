# netcup-dns-api documentation

netcup-dns-api is a Go library for the DNS APIs of [netcup](https://www.netcup.eu). It lets your
Go program read and change DNS records, for example to answer an ACME DNS-01 challenge.

Start with the page that matches your situation:

| Page                                        | Read it when                                                       |
| ------------------------------------------- | ------------------------------------------------------------------ |
| [Getting started](getting-started.md)       | You want to install the library and make a first call.             |
| [Legacy CCP API](legacy-api.md)             | Your domain is on the legacy DNS backend and uses a login session. |
| [CloudDNS API](cloud-dns-api.md)            | Your domain is on the current DNS backend and you use an API key.  |
| [Handling errors](error-handling.md)        | You need to tell a real failure from an expected answer.           |
| [Troubleshooting](troubleshooting.md)       | Something does not work, or a change is not visible yet.           |
| [Verifying releases](verifying-releases.md) | You want to check that a release came from the maintainer.         |
| [Development](development.md)               | You want to build, test, or contribute.                            |

The official netcup API documentation is at [netcup.com/en/helpcenter/documentation/netcup-api](https://www.netcup.com/en/helpcenter/documentation/netcup-api).

Not sure which API your domain uses? Ask netcup support, or check in the netcup customer
control panel which DNS backend the domain is on. The legacy API works with the CCP account
login; the CloudDNS API needs an API key created in the control panel.




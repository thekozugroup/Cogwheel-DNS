# Cogwheel documentation

[Project overview](../README.md) · [Latest release](https://github.com/thekozugroup/Cogwheel-DNS/releases/latest) · [Changes](../CHANGELOG.md)

## Set up a home network

| I want to | Start here |
| --- | --- |
| Choose a host and reserve its address | [What you need first](QUICKSTART.md#what-you-need-first) |
| Install a published image | [Linux](QUICKSTART.md#linux-with-docker) · [Raspberry Pi](QUICKSTART.md#raspberry-pi) · [Unraid](QUICKSTART.md#unraid) · [Compose](QUICKSTART.md#docker-compose-from-a-clone) |
| Build from source | [Docker](QUICKSTART.md#build-it-yourself) · [Native systemd service](QUICKSTART.md#without-docker) · [Local development](../README.md#run-from-source) |
| Check access and privacy | [Security model and reporting](../SECURITY.md) |
| Try one device and connect the router | [First connection](QUICKSTART.md#connect-your-first-device) |

## Use the dashboard

| I want to | Start here |
| --- | --- |
| Read the chart, filter Activity or find a device | [The five screens](USING.md#the-five-screens) |
| Confirm a device is using Cogwheel | [Check a client](USING.md#is-it-actually-filtering-my-device) |
| Fix a blocked login or payment page | [When a site breaks](USING.md#when-a-site-breaks) |
| Understand conflicting rules | [Which rule wins](USING.md#which-rule-wins) · [Protected names](USING.md#names-that-can-never-be-blocked) |
| Manage query history | [Retention and clearing](USING.md#what-is-recorded-and-for-how-long) |
| Decide whether to enable AI review | [How review works](USING.md#ai-review-if-your-household-turns-it-on) · [Data and cost controls](DEPLOYMENT.md#94-ai-review) |

## Operate an appliance

- [Check readiness and DNS](DEPLOYMENT.md#7-post-install-verification-checklist) · [Troubleshoot by symptom](DEPLOYMENT.md#8-troubleshooting)
- [Configuration reference](DEPLOYMENT.md#9-configuration-reference) · [Annotated environment file](../.env.example) · [Encrypted DNS](DEPLOYMENT.md#91-encrypting-queries-to-the-upstream-resolver)
- [Upgrade or roll back](DEPLOYMENT.md#10-upgrades-and-rollback) · [Back up and restore](DEPLOYMENT.md#11-backup-and-restore) · [Uninstall](DEPLOYMENT.md#12-uninstall)

## Work on Cogwheel

- [Workspace and checks](../CONTRIBUTING.md) · [Web app](../apps/cogwheel-web/README.md) · [Design and accessibility](DESIGN.md)
- [Architecture](ARCHITECTURE.md) · [Architecture decisions](adr/README.md) · [API, storage and policy specification](spec-dnsnet-plus-four.md)
- [Benchmark the resolver](../scripts/bench/README.md) · [Release a version](RELEASING.md)

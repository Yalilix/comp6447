create digital ocean droplet

follow the steps

then run `ssh -i ~/.ssh/id_ed25519 root@134.199.147.241`
(replace the address after the @ if needed)

then go to ~/.ssh/config and add this:

```
Host gdb
	HostName 134.199.147.241
	User root
	IdentityFile ~/.ssh/id_ed25519

```

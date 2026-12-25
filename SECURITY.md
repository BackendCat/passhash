# Security

## What counts

passhash keeps passwords, and reads stored texts that may be damaged or made by others. A report is wanted for:

- a password that `verify` accepts although the stored hash is of another one, or a right one that it refuses;
- a text that makes `verify` or `needs_rehash` panic, or take more than the limits that the README gives;
- a definition in a `specs/` folder that is not what its standard says;
- a time or a memory access that tells more about a password or a hash than the README says;
- a theorem that is stated so that it is empty, or proved from an axiom, or a build rule that turns proofs off without saying so.

Not a vulnerability, since the README says it: memory that is not wiped, places in memory that depend on the password in
Argon2id and scrypt, and a program that runs out of memory. A problem in Rattle's compiler or in AnTT belongs to
[Rattle](https://github.com/anthropics/rattle).

## How to report

Use "Report a vulnerability" on the Security tab of the repository, which is private. Please do not open a public issue
before there is a fix. Say the version, the call and its arguments, and what you saw. Never send a real password or its hash.

Only the latest version is maintained.

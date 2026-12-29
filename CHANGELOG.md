# Changelog

## 0.8.6 - 2026-12-29 08:55:58Z

### ⚙️ Miscellaneous Tasks

- *(dependencies)* Update dependencies

## 0.8.5 - 2026-12-09 09:16:47Z

### ⚙️ Miscellaneous Tasks

- *(dependencies)* Update dependencies

## 0.8.4 - 2026-12-07 16:00:46Z

### ⚙️ Miscellaneous Tasks

- *(dependencies)* Update dependencies

## 0.8.3 - 2026-12-04 11:23:04Z

### ⚙️ Miscellaneous Tasks

- *(dependencies)* Update dependencies

## 0.8.2 - 2026-11-24 09:17:13Z

### 🐛 Bug Fixes

- Make LDAPOperation::operation_apply_cmp a total order

## 0.8.1 - 2026-11-23 09:30:24Z

### ⚙️ Miscellaneous Tasks

- *(dependencies)* Update dependencies

## 0.8.0 - 2026-11-16 15:16:03Z

### ⚙️ Miscellaneous Tasks

- *(dependencies)* Update dependencies

## 0.7.5 - 2026-10-21 10:16:08Z

### 🐛 Bug Fixes

- *(clippy)* Move shared Ok(()) out of match arms in Display impls

### ⚙️ Miscellaneous Tasks

- *(dependencies)* Update dependencies

## 0.7.4 - 2026-08-25 11:12:35Z

### ⚙️ Miscellaneous Tasks

- *(dependencies)* Update dependencies

## 0.7.3 - 2026-06-08 12:17:42Z

### ⚙️ Miscellaneous Tasks

- Update repository to latest cargo-generate template standards
- *(template)* Sync release.sh and add Cross.toml from template
- *(dependencies)* Update dependencies

## 0.7.2 - 2026-02-09 14:59:52Z

### ⚙️ Miscellaneous Tasks

- *(dependencies)* Update dependencies

## 0.7.1 - 2026-01-09 10:51:43Z

### 🐛 Bug Fixes

- *(schema)* Fix parsing of optional tags

## 0.7.0 - 2026-01-08 12:44:28Z

### 🚀 Features

- *(release)* Add release.sh and cliff and rumdl config

### ⚙️ Miscellaneous Tasks

- *(dependencies)* Update dependencies

## 0.6.2

update dependencies

## 0.6.1

update dependencies

## 0.6.0

add conversion traits and implementations and error types for use with new
ldap-macros crate to allow ldap searches (via ldap-utils crate) to auto-convert
types to Rust types

## 0.5.1

update dependencies

## 0.5.0

ensure all the various feature combinations compile
document features in README

## 0.4.7

update dependencies

## 0.4.6

update dependencies

## 0.4.5

update dependencies

## 0.4.4

update dependencies

## 0.4.3

update dependencies

## 0.4.2

update dependencies

## 0.4.1

update dependencies, including some incompatible updates

## 0.4.0

update dependencies, including some incompatible updates
sort dependencies in Cargo.toml with cargo sort
update deny.toml to new format

## 0.3.0

update dependencies, including some incompatible updates

## 0.2.3

fix SPDX license expression
update dependencies to get rid of unmaintained indirect ones

## 0.2.2

add proper error display for chumsky parser errors via ariadne
add function to return combined attributes from an LDAPEntry as required by
add operation

## 0.2.1

add FromStr instances for KeyStringOrOID, RelativeDistinguishedName and
DistinguishedName

## 0.2.0

update ldap3 dependency to 0.10.5 or above (earlier 0.10 have a bug with SASL
external auth)

## 0.1.3

fix parser tests
add various trait implementations to DN and RND types
add LDAPEntry, LDAPOperation types

## 0.1.2

add From/TryFrom instances
add more functions to find values in the LDAPSchema
change functions to find values in the LDAPSchema to work on anything with an
impl `TryFrom<KeyStringOrOID>`
add Hash instances
add functions to return required and allowed attributes for a given objectClass

## 0.1.1

add serde support

## 0.1.0

Initial Release

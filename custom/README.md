# Client Customizations (`custom/`)

Files in this directory are owned by your organization's private copy of `FlyCockpit/tower`.
Upstream releases will never edit files here, keeping `git merge upstream/main` conflict-free.

Typical uses:

- Theme CSS overrides imported after `@tower/ui/globals.css`
- Organization-specific email templates or custom webhook adapters
- Custom OIDC/SAML claim mappers

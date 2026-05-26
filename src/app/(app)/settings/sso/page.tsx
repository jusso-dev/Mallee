import { eq } from "drizzle-orm";
import { db } from "@/db";
import { samlProviders, ssoProviders } from "@/db/schema";
import { requireSession } from "@/lib/auth-helpers";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Button } from "@/components/ui/button";
import { createOidcProvider, createSamlProvider, updatePublicExplore } from "./actions";

export default async function SsoSettingsPage() {
  const ctx = await requireSession();
  const oidc = await db
    .select()
    .from(ssoProviders)
    .where(eq(ssoProviders.organisationId, ctx.organisation.id));
  const saml = await db
    .select()
    .from(samlProviders)
    .where(eq(samlProviders.organisationId, ctx.organisation.id));
  const settings = ctx.organisation.settings as Record<string, unknown>;
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">SSO and public access</h1>
        <p className="text-sm text-muted-foreground">
          Configure enterprise sign-on and opt-in public component exploration.
        </p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Public explore</CardTitle>
        </CardHeader>
        <CardContent>
          <form action={updatePublicExplore} className="flex items-center gap-3 text-sm">
            <input
              id="publicExplore"
              name="publicExplore"
              type="checkbox"
              defaultChecked={settings.public_explore === true}
            />
            <Label htmlFor="publicExplore">Allow unauthenticated aggregate component search</Label>
            <Button type="submit" size="sm">Save</Button>
          </form>
        </CardContent>
      </Card>

      <div className="grid gap-6 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>OIDC providers ({oidc.length})</CardTitle>
          </CardHeader>
          <CardContent>
            <form action={createOidcProvider} className="space-y-3">
              <Field name="name" label="Name" placeholder="Google Workspace" />
              <Field name="discoveryUrl" label="Discovery URL" placeholder="https://accounts.google.com/.well-known/openid-configuration" />
              <Field name="clientId" label="Client ID" />
              <Field name="clientSecret" label="Client secret" type="password" />
              <Field name="emailDomain" label="Allowed email domain" placeholder="example.com" />
              <Field name="groupRoleMap" label="Group role map" placeholder="security-admins=admin" />
              <select name="defaultRole" className="w-full rounded-md border border-input bg-background px-3 py-2 text-sm">
                <option value="read_only">read_only</option>
                <option value="maintainer">maintainer</option>
                <option value="admin">admin</option>
              </select>
              <Button type="submit">Add OIDC provider</Button>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>SAML providers ({saml.length})</CardTitle>
          </CardHeader>
          <CardContent>
            <form action={createSamlProvider} className="space-y-3">
              <Field name="name" label="Name" placeholder="Okta SAML" />
              <Label htmlFor="metadataXml">Metadata XML</Label>
              <textarea
                id="metadataXml"
                name="metadataXml"
                className="min-h-32 w-full rounded-md border border-input bg-background px-3 py-2 font-mono text-xs"
              />
              <Field name="groupRoleMap" label="Group role map" placeholder="admins=admin" />
              <select name="defaultRole" className="w-full rounded-md border border-input bg-background px-3 py-2 text-sm">
                <option value="read_only">read_only</option>
                <option value="maintainer">maintainer</option>
                <option value="admin">admin</option>
              </select>
              <Button type="submit">Add SAML provider</Button>
            </form>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

function Field({
  name,
  label,
  placeholder,
  type = "text",
}: {
  name: string;
  label: string;
  placeholder?: string;
  type?: string;
}) {
  return (
    <div className="space-y-1">
      <Label htmlFor={name}>{label}</Label>
      <Input id={name} name={name} placeholder={placeholder} type={type} />
    </div>
  );
}

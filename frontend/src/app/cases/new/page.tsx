"use client";

import * as React from "react";
import Link from "next/link";
import { useMutation } from "@tanstack/react-query";
import { FolderPlus } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Textarea } from "@/components/ui/input";
import { Field } from "@/components/ui/label";
import {
  PageBody,
  PageHeader,
  SectionHeading,
} from "@/components/forensic/page-header";
import { StatePanel } from "@/components/forensic/state-panel";
import { Identifier } from "@/components/forensic/identifiers";
import { createCase } from "@/lib/api/endpoints";
import { ApiError } from "@/lib/api/errors";

/**
 * The create-case flow.
 *
 * The validation that matters is the API's: the client checks what it
 * can check (a name is required, a name is not too long, a description
 * is not too long) and the API checks everything else. A field error
 * from the API is attached to the field the API named, so the analyst
 * is told *which* field the server refused rather than that something
 * was wrong.
 *
 * The case is only announced as created once the API has confirmed it.
 */
export default function NewCasePage() {
  const [name, setName] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [tags, setTags] = React.useState("");
  const [retentionPolicy, setRetentionPolicy] = React.useState("");
  const [legalHold, setLegalHold] = React.useState(false);
  const [fieldErrors, setFieldErrors] = React.useState<Record<string, string>>(
    {},
  );
  const [formError, setFormError] = React.useState<string | null>(null);
  const [created, setCreated] = React.useState<{
    id: string;
    name: string;
  } | null>(null);

  const mutation = useMutation({
    mutationFn: () =>
      createCase({
        name: name.trim(),
        description: description.trim() ? description.trim() : null,
        retention_policy: retentionPolicy.trim()
          ? retentionPolicy.trim()
          : null,
        legal_hold: legalHold,
        tags: tags
          .split(",")
          .map((tag) => tag.trim())
          .filter(Boolean),
      }),
    onSuccess: (record) => {
      setCreated({ id: record.id, name: record.name });
      setFieldErrors({});
      setFormError(null);
    },
    onError: (error) => {
      if (error instanceof ApiError) {
        const errors: Record<string, string> = {};
        for (const detail of error.details) {
          errors[detail.location] = detail.message;
        }
        setFieldErrors(errors);
        setFormError(
          errors["name"]
            ? null
            : `${error.message || error.displayMessage}${
                error.correlationId
                  ? ` (correlation id ${error.correlationId})`
                  : ""
              }`,
        );
      } else {
        setFormError("The case could not be created.");
      }
    },
  });

  const validate = (): boolean => {
    const errors: Record<string, string> = {};
    if (!name.trim()) {
      errors["name"] = "A case needs a name.";
    } else if (name.trim().length > 255) {
      errors["name"] = "The name may be at most 255 characters.";
    }
    if (description.length > 4096) {
      errors["description"] = "The description may be at most 4096 characters.";
    }
    setFieldErrors(errors);
    return Object.keys(errors).length === 0;
  };

  const submit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFormError(null);
    if (!validate()) return;
    mutation.mutate();
  };

  if (created) {
    return (
      <>
        <PageHeader
          title="Case created"
          description="The case is persisted. Its identifier is below, and it is the identifier every other screen of this case uses."
        />
        <PageBody className="max-w-2xl">
          <Card>
            <CardContent>
              <StatePanel
                kind="empty"
                title={`The case “${created.name}” exists.`}
                description="Nothing has been uploaded into it yet. The next step is to add an artifact."
              >
                <div className="flex flex-wrap items-center gap-2">
                  <Identifier value={created.id} kind="case" />
                  <Button asChild size="sm">
                    <Link
                      href={`/cases/${encodeURIComponent(created.id)}/artifacts`}
                    >
                      Open the artifacts
                    </Link>
                  </Button>
                  <Button asChild size="sm" variant="secondary">
                    <Link href={`/cases/${encodeURIComponent(created.id)}`}>
                      Open the case
                    </Link>
                  </Button>
                </div>
              </StatePanel>
            </CardContent>
          </Card>
        </PageBody>
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="New case"
        description="A case is the unit of ownership: the evidence of one investigation, and the boundary every authorization decision is made against."
      />
      <PageBody className="max-w-3xl">
        <Card>
          <CardHeader>
            <CardTitle className="text-sm">Case details</CardTitle>
            <p className="text-xs text-muted-foreground">
              The name is required. Everything else can be left empty and
              recorded later.
            </p>
          </CardHeader>
          <CardContent>
            <form onSubmit={submit} className="space-y-6" noValidate>
              {formError ? <StatePanel kind="error" title={formError} /> : null}

              <section className="space-y-4">
                <SectionHeading>Basic information</SectionHeading>

                <Field
                  id="case-name"
                  label="Name"
                  required
                  error={fieldErrors["name"]}
                  description="What the investigation is called. It is shown in the case list."
                >
                  {(props) => (
                    <Input
                      {...props}
                      value={name}
                      onChange={(event) => setName(event.target.value)}
                      placeholder="Suspicious installer — March"
                      maxLength={255}
                    />
                  )}
                </Field>

                <Field
                  id="case-description"
                  label="Description"
                  error={fieldErrors["description"]}
                  description="What the question is. Optional, and it is never analysed."
                >
                  {(props) => (
                    <Textarea
                      {...props}
                      value={description}
                      onChange={(event) => setDescription(event.target.value)}
                      rows={4}
                    />
                  )}
                </Field>
              </section>

              <section className="space-y-4">
                <SectionHeading>Classification</SectionHeading>

                <Field
                  id="case-tags"
                  label="Tags"
                  error={fieldErrors["tags"]}
                  description="Comma separated. They are labels for the analyst, and nothing else."
                >
                  {(props) => (
                    <Input
                      {...props}
                      value={tags}
                      onChange={(event) => setTags(event.target.value)}
                      placeholder="phishing, sideload"
                    />
                  )}
                </Field>

                <Field
                  id="case-retention"
                  label="Retention policy"
                  error={fieldErrors["retention_policy"]}
                  description="How long the evidence is kept. Optional."
                >
                  {(props) => (
                    <Input
                      {...props}
                      value={retentionPolicy}
                      onChange={(event) =>
                        setRetentionPolicy(event.target.value)
                      }
                      placeholder="default"
                    />
                  )}
                </Field>

                <label className="flex items-start gap-2 text-sm text-foreground">
                  <input
                    type="checkbox"
                    checked={legalHold}
                    onChange={(event) => setLegalHold(event.target.checked)}
                    className="mt-0.5 size-4 rounded border-border dt-focus-ring"
                  />
                  <span>
                    Legal hold
                    <span className="block text-xs text-muted-foreground">
                      The retention workflow will not remove this case while the
                      hold stands.
                    </span>
                  </span>
                </label>
              </section>

              <div className="flex flex-wrap items-center gap-2 border-t border-border pt-4">
                <Button
                  type="submit"
                  disabled={mutation.isPending}
                  className="gap-2"
                >
                  <FolderPlus className="size-4" aria-hidden="true" />
                  {mutation.isPending ? "Creating…" : "Create the case"}
                </Button>
                <Button asChild variant="ghost" size="sm">
                  <Link href="/cases">Cancel</Link>
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>
      </PageBody>
    </>
  );
}

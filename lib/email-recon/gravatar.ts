import type { EmailReconContext, JsonFetchResult } from "./context";
import { fetchHead, fetchJson } from "./context";
import type { GravatarProfile, GravatarLinkedAccount } from "./types";

const GRAVATAR_AVATAR_URL = "https://gravatar.com/avatar/";
const GRAVATAR_PROFILE_URL = "https://gravatar.com/";

type GravatarApiResponse = {
  entry?: Array<{
    displayName?: string;
    aboutMe?: string;
    thumbnailUrl?: string;
    profileUrl?: string;
    accounts?: Array<{
      shortname?: string;
      url?: string;
    }>;
  }>;
};

export async function lookupGravatar(
  gravatarMd5: string,
  context: EmailReconContext,
): Promise<GravatarProfile | null> {
  const avatarUrl = `${GRAVATAR_AVATAR_URL}${gravatarMd5}?d=404`;
  const headResult = await fetchHead(avatarUrl, context);
  if (!headResult.exists) {
    for (const warning of headResult.warnings) {
      context.warnings.add(warning);
    }
    return null;
  }

  const profileUrl = `${GRAVATAR_PROFILE_URL}${gravatarMd5}.json`;
  const jsonResult: JsonFetchResult<GravatarApiResponse> = await fetchJson(
    profileUrl,
    context,
    { headers: { accept: "application/json" } },
  );

  for (const warning of jsonResult.warnings) {
    context.warnings.add(warning);
  }

  if (!jsonResult.data || !jsonResult.data.entry?.length) {
    return {
      hash: gravatarMd5,
      profileUrl: null,
      displayName: null,
      aboutMe: null,
      accounts: [],
      avatarUrl,
    };
  }

  const entry = jsonResult.data.entry[0];
  const accounts: GravatarLinkedAccount[] = (entry.accounts ?? []).flatMap(
    (account) => {
      if (!account.shortname || !account.url) return [];
      return [{ platform: account.shortname, url: account.url }];
    },
  );

  return {
    hash: gravatarMd5,
    profileUrl: entry.profileUrl ?? null,
    displayName: entry.displayName ?? null,
    aboutMe: entry.aboutMe ?? null,
    accounts,
    avatarUrl,
  };
}

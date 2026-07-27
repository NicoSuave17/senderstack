import { revokeApiKey } from "@/lib/auth/api-keys";
import {
  AuthenticationError,
  requireSameOrigin,
  requireSessionUser,
} from "@/lib/auth/session";

export const dynamic = "force-dynamic";

export async function DELETE(
  request: Request,
  context: { params: Promise<{ id: string }> },
): Promise<Response> {
  try {
    requireSameOrigin(request);
    const user = await requireSessionUser(request);
    const { id } = await context.params;
    const revoked = await revokeApiKey(user.id, id);
    return revoked
      ? Response.json({ revoked: true })
      : Response.json(
          { error: "This API key does not exist or is already revoked." },
          { status: 404 },
        );
  } catch (error) {
    const status =
      error instanceof AuthenticationError ? error.status : 500;
    return Response.json(
      {
        error:
          error instanceof AuthenticationError
            ? error.message
            : "The API key could not be revoked.",
      },
      { status },
    );
  }
}

import { env } from "cloudflare:workers";

export class MissingRuntimeConfigurationError extends Error {
  constructor(name: string) {
    super(`SenderStack is missing the required ${name} runtime setting.`);
    this.name = "MissingRuntimeConfigurationError";
  }
}

export function runtimeValue(name: string): string | null {
  const value = Reflect.get(env, name);
  return typeof value === "string" && value.trim().length > 0
    ? value.trim()
    : null;
}

export function requiredRuntimeValue(name: string): string {
  const value = runtimeValue(name);
  if (!value) throw new MissingRuntimeConfigurationError(name);
  return value;
}

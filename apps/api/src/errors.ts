export class AppError extends Error {
  constructor(public status: number, public code: string, message?: string, public details?: { field: string; reason: string }[]) {
    super(message ?? code);
  }
}
export const notFound = () => new AppError(404, "not_found", "Resource not found");

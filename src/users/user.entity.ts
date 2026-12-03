export enum Role {
  USER = 'user',
  ADMIN = 'admin',
}

export interface User {
  id: string;
  email: string;
  name: string;
  passwordHash: string;
  role: Role;
  refreshTokenHash: string | null;
  createdAt: Date;
}

export type SafeUser = Omit<User, 'passwordHash' | 'refreshTokenHash'>;

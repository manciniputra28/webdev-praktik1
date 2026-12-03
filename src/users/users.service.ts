import { Injectable } from '@nestjs/common';
import { randomUUID } from 'node:crypto';
import { Role, SafeUser, User } from './user.entity.js';

@Injectable()
export class UsersService {
  private readonly users = new Map<string, User>();

  create(params: {
    email: string;
    name: string;
    passwordHash: string;
    role?: Role;
  }): User {
    const user: User = {
      id: randomUUID(),
      email: params.email.toLowerCase(),
      name: params.name,
      passwordHash: params.passwordHash,
      role: params.role ?? Role.USER,
      refreshTokenHash: null,
      createdAt: new Date(),
    };
    this.users.set(user.id, user);
    return user;
  }

  findByEmail(email: string): User | undefined {
    const normalized = email.toLowerCase();
    for (const user of this.users.values()) {
      if (user.email === normalized) {
        return user;
      }
    }
    return undefined;
  }

  findById(id: string): User | undefined {
    return this.users.get(id);
  }

  updateRefreshTokenHash(
    userId: string,
    refreshTokenHash: string | null,
  ): void {
    const user = this.users.get(userId);
    if (user) {
      user.refreshTokenHash = refreshTokenHash;
    }
  }

  setRole(userId: string, role: Role): User | undefined {
    const user = this.users.get(userId);
    if (user) {
      user.role = role;
    }
    return user;
  }

  findAllSafe(): SafeUser[] {
    return Array.from(this.users.values()).map((user) => this.toSafeUser(user));
  }

  toSafeUser(user: User): SafeUser {
    const { passwordHash: _pw, refreshTokenHash: _rt, ...safeUser } = user;
    return safeUser;
  }
}

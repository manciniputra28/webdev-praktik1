import { INestApplication } from '@nestjs/common';
import { Test, TestingModule } from '@nestjs/testing';
import request from 'supertest';
import { App } from 'supertest/types.js';
import { AppModule } from './../src/app.module.js';
import { configureApp } from './../src/app.setup.js';
import { Role } from './../src/users/user.entity.js';
import { UsersService } from './../src/users/users.service.js';

function extractCookie(setCookieHeader: string[] | string | undefined, name: string): string {
  const cookies = Array.isArray(setCookieHeader)
    ? setCookieHeader
    : setCookieHeader
      ? [setCookieHeader]
      : [];
  const match = cookies.find((c) => c.startsWith(`${name}=`));
  if (!match) {
    throw new Error(`Cookie ${name} not found`);
  }
  return match;
}

describe('Praktik 1: Backend NestJS Auth & Security (e2e)', () => {
  let app: INestApplication<App>;
  let usersService: UsersService;

  beforeEach(async () => {
    process.env.JWT_SECRET = 'test-jwt-secret-key-min-32-chars!!';
    process.env.JWT_REFRESH_SECRET = 'test-refresh-secret-key-min-32!!';
    process.env.CORS_ORIGIN = 'http://localhost:5173';

    const moduleFixture: TestingModule = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();

    app = moduleFixture.createNestApplication();
    configureApp(app);
    await app.init();

    usersService = app.get(UsersService);
  });

  afterEach(async () => {
    await app.close();
  });

  it('1. Registrasi: validates DTO via ValidationPipe and hashes password with bcrypt', async () => {
    // Rejects invalid payload
    await request(app.getHttpServer())
      .post('/auth/register')
      .send({ email: 'not-an-email', name: '', password: '123', extra: true })
      .expect(400);

    // Registers valid user and omits passwordHash
    const res = await request(app.getHttpServer())
      .post('/auth/register')
      .send({
        email: 'alice@example.com',
        name: 'Alice',
        password: 'password123',
      })
      .expect(201);

    expect(res.body.email).toBe('alice@example.com');
    expect(res.body.role).toBe(Role.USER);
    expect(res.body.passwordHash).toBeUndefined();
    expect(res.body.password).toBeUndefined();

    const stored = usersService.findByEmail('alice@example.com');
    expect(stored).toBeDefined();
    expect(stored?.passwordHash).not.toBe('password123');
    expect(stored?.passwordHash.startsWith('$2')).toBe(true);
  });

  it('2 & 3. Login, Refresh rotation, Logout revocation, and cookie path=/auth', async () => {
    await request(app.getHttpServer())
      .post('/auth/register')
      .send({
        email: 'alice@example.com',
        name: 'Alice',
        password: 'password123',
      })
      .expect(201);

    // Wrong password rejected
    await request(app.getHttpServer())
      .post('/auth/login')
      .send({ email: 'alice@example.com', password: 'wrong-password' })
      .expect(401);

    // Valid login
    const loginRes = await request(app.getHttpServer())
      .post('/auth/login')
      .send({ email: 'alice@example.com', password: 'password123' })
      .expect(200);

    expect(loginRes.body.accessToken).toBeDefined();
    expect(loginRes.body.user.passwordHash).toBeUndefined();

    const firstCookie = extractCookie(loginRes.headers['set-cookie'], 'refresh_token');
    expect(firstCookie).toContain('HttpOnly');
    expect(firstCookie).toContain('Path=/auth');

    const firstCookiePair = firstCookie.split(';')[0];

    // Refresh rotates token
    const refreshRes = await request(app.getHttpServer())
      .post('/auth/refresh')
      .set('Cookie', firstCookiePair)
      .expect(200);

    expect(refreshRes.body.accessToken).toBeDefined();
    const rotatedCookie = extractCookie(refreshRes.headers['set-cookie'], 'refresh_token');
    const rotatedCookiePair = rotatedCookie.split(';')[0];
    expect(rotatedCookiePair).not.toBe(firstCookiePair);

    // Old refresh token cannot be reused after rotation
    await request(app.getHttpServer())
      .post('/auth/refresh')
      .set('Cookie', firstCookiePair)
      .expect(401);

    // Logout revokes refresh token and clears cookie
    // Note: since old token reuse revoked the session, login again first
    const login2Res = await request(app.getHttpServer())
      .post('/auth/login')
      .send({ email: 'alice@example.com', password: 'password123' })
      .expect(200);

    const cookie2Pair = extractCookie(login2Res.headers['set-cookie'], 'refresh_token').split(';')[0];

    const logoutRes = await request(app.getHttpServer())
      .post('/auth/logout')
      .set('Cookie', cookie2Pair)
      .expect(200);

    expect(logoutRes.body.message).toBe('Logged out successfully');

    // Revoked token cannot refresh
    await request(app.getHttpServer())
      .post('/auth/refresh')
      .set('Cookie', cookie2Pair)
      .expect(401);
  });

  it('4 & 5. JwtAuthGuard on /auth/me, RolesGuard on admin endpoints, and ownership on GET /datasets/:id', async () => {
    // Unauthenticated /auth/me -> 401
    await request(app.getHttpServer()).get('/auth/me').expect(401);

    // Register Alice, Bob & Admin
    await request(app.getHttpServer())
      .post('/auth/register')
      .send({ email: 'alice@example.com', name: 'Alice', password: 'password123' })
      .expect(201);

    await request(app.getHttpServer())
      .post('/auth/register')
      .send({ email: 'bob@example.com', name: 'Bob', password: 'password123' })
      .expect(201);

    const adminUserRes = await request(app.getHttpServer())
      .post('/auth/register')
      .send({ email: 'admin@example.com', name: 'Admin', password: 'password123' })
      .expect(201);
    usersService.setRole(adminUserRes.body.id, Role.ADMIN);

    const aliceLogin = await request(app.getHttpServer())
      .post('/auth/login')
      .send({ email: 'alice@example.com', password: 'password123' })
      .expect(200);
    const aliceToken = aliceLogin.body.accessToken as string;

    const bobLogin = await request(app.getHttpServer())
      .post('/auth/login')
      .send({ email: 'bob@example.com', password: 'password123' })
      .expect(200);
    const bobToken = bobLogin.body.accessToken as string;

    const adminLogin = await request(app.getHttpServer())
      .post('/auth/login')
      .send({ email: 'admin@example.com', password: 'password123' })
      .expect(200);
    const adminToken = adminLogin.body.accessToken as string;

    // GET /auth/me returns SafeUser without passwordHash
    const meRes = await request(app.getHttpServer())
      .get('/auth/me')
      .set('Authorization', `Bearer ${aliceToken}`)
      .expect(200);
    expect(meRes.body.email).toBe('alice@example.com');
    expect(meRes.body.passwordHash).toBeUndefined();

    // RolesGuard blocks non-admin on /auth/admin and /datasets
    await request(app.getHttpServer())
      .get('/auth/admin')
      .set('Authorization', `Bearer ${aliceToken}`)
      .expect(403);

    await request(app.getHttpServer())
      .get('/datasets')
      .set('Authorization', `Bearer ${aliceToken}`)
      .expect(403);

    // Admin can access /auth/admin and /datasets
    await request(app.getHttpServer())
      .get('/auth/admin')
      .set('Authorization', `Bearer ${adminToken}`)
      .expect(200);

    // Alice creates a dataset
    const datasetRes = await request(app.getHttpServer())
      .post('/datasets')
      .set('Authorization', `Bearer ${aliceToken}`)
      .send({ title: 'Alice Dataset', description: 'Private data' })
      .expect(201);
    const datasetId = datasetRes.body.id as string;

    // Owner (Alice) can access GET /datasets/:id
    await request(app.getHttpServer())
      .get(`/datasets/${datasetId}`)
      .set('Authorization', `Bearer ${aliceToken}`)
      .expect(200);

    // Non-owner (Bob) gets 403 Forbidden
    await request(app.getHttpServer())
      .get(`/datasets/${datasetId}`)
      .set('Authorization', `Bearer ${bobToken}`)
      .expect(403);

    // Admin can access
    await request(app.getHttpServer())
      .get(`/datasets/${datasetId}`)
      .set('Authorization', `Bearer ${adminToken}`)
      .expect(200);
  });

  it('6. Pertahanan: Helmet headers, explicit CORS + credentials, and 5/min login rate limit', async () => {
    // Helmet & CORS headers
    const corsRes = await request(app.getHttpServer())
      .get('/')
      .set('Origin', 'http://localhost:5173')
      .expect(200);

    expect(corsRes.headers['x-content-type-options']).toBe('nosniff');
    expect(corsRes.headers['access-control-allow-origin']).toBe('http://localhost:5173');
    expect(corsRes.headers['access-control-allow-credentials']).toBe('true');

    // Disallowed origin does not receive Allow-Origin
    const badOriginRes = await request(app.getHttpServer())
      .get('/')
      .set('Origin', 'https://evil.example.com')
      .expect(200);
    expect(badOriginRes.headers['access-control-allow-origin']).toBeUndefined();

    // Fresh app instance to test 5/min login throttle cleanly
    const throttleModule: TestingModule = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();
    const throttleApp = throttleModule.createNestApplication();
    configureApp(throttleApp);
    await throttleApp.init();

    try {
      for (let i = 0; i < 5; i++) {
        await request(throttleApp.getHttpServer())
          .post('/auth/login')
          .send({ email: 'nobody@example.com', password: 'password123' })
          .expect(401);
      }

      // 6th attempt within 1 minute must be throttled (429)
      await request(throttleApp.getHttpServer())
        .post('/auth/login')
        .send({ email: 'nobody@example.com', password: 'password123' })
        .expect(429);
    } finally {
      await throttleApp.close();
    }
  });
});

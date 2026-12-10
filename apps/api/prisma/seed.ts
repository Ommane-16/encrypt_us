import { PrismaClient } from '@prisma/client';
import * as bcrypt from 'bcrypt';

const prisma = new PrismaClient();

async function main() {
  if (process.env.NODE_ENV === 'production' && process.env.ALLOW_DEMO_SEED !== 'true') {
    throw new Error('Refusing to seed development accounts (known password) in production.');
  }
  console.log('🌱 Seeding development database...\n');

  const passwordHash = await bcrypt.hash('password123', 10);

  // ── Create demo users ──────────────────────────
  const alice = await prisma.user.upsert({
    where: { email: 'alice@example.test' },
    update: {},
    create: {
      email: 'alice@example.test',
      username: 'alice',
      passwordHash,
      name: 'Alice Johnson',
      isVerified: true,
      isOnline: false,
    },
  });
  console.log(`  ✓ User: ${alice.name} (${alice.email})`);

  const bob = await prisma.user.upsert({
    where: { email: 'bob@example.test' },
    update: {},
    create: {
      email: 'bob@example.test',
      username: 'bob',
      passwordHash,
      name: 'Bob Smith',
      isVerified: true,
      isOnline: false,
    },
  });
  console.log(`  ✓ User: ${bob.name} (${bob.email})`);

  const charlie = await prisma.user.upsert({
    where: { email: 'charlie@example.test' },
    update: {},
    create: {
      email: 'charlie@example.test',
      username: 'charlie',
      passwordHash,
      name: 'Charlie Davis',
      isVerified: true,
      isOnline: false,
    },
  });
  console.log(`  ✓ User: ${charlie.name} (${charlie.email})`);

  // ── Create demo organization ───────────────────
  const org = await prisma.organization.upsert({
    where: { slug: 'acme-corp' },
    update: {},
    create: {
      name: 'Acme Corporation',
      slug: 'acme-corp',
    },
  });
  console.log(`  ✓ Organization: ${org.name}`);

  // Add members to organization
  for (const user of [alice, bob, charlie]) {
    await prisma.organizationMember.upsert({
      where: { userId_organizationId: { userId: user.id, organizationId: org.id } },
      update: {},
      create: {
        userId: user.id,
        organizationId: org.id,
        role: user.id === alice.id ? 'ORGANIZATION_ADMIN' : 'MEMBER',
      },
    });
  }
  console.log(`  ✓ Organization members added`);

  // ── Create demo conversations ──────────────────
  const aliceBobConvo = await prisma.conversation.create({
    data: {
      type: 'DIRECT',
      members: {
        create: [
          { userId: alice.id, role: 'MEMBER' },
          { userId: bob.id, role: 'MEMBER' },
        ],
      },
    },
  });

  // Seed some messages
  const seedMessages = [
    { senderId: alice.id, content: 'Hey Bob, I need to send you the Project Phoenix files.', type: 'TEXT' },
    { senderId: bob.id, content: 'Sure, send them over securely please.', type: 'TEXT' },
    { senderId: alice.id, content: 'I\'ll use the secure send feature. One moment.', type: 'TEXT' },
  ];

  for (const msg of seedMessages) {
    await prisma.message.create({
      data: { conversationId: aliceBobConvo.id, ...msg },
    });
  }
  console.log(`  ✓ Conversation: Alice ↔ Bob (with messages)`);

  const groupConvo = await prisma.conversation.create({
    data: {
      type: 'GROUP',
      name: 'Project Phoenix',
      members: {
        create: [
          { userId: alice.id, role: 'ADMIN' },
          { userId: bob.id, role: 'MEMBER' },
          { userId: charlie.id, role: 'MEMBER' },
        ],
      },
    },
  });

  await prisma.message.create({
    data: {
      conversationId: groupConvo.id,
      senderId: alice.id,
      content: 'Welcome to Project Phoenix. All files shared here must use secure send.',
      type: 'TEXT',
    },
  });
  console.log(`  ✓ Conversation: Project Phoenix (group)`);

  console.log('\n✅ Seed complete!\n');
  console.log('Demo accounts (password: password123):');
  console.log('  • alice@example.test');
  console.log('  • bob@example.test');
  console.log('  • charlie@example.test');
  console.log('\n⚠️  These are development-only accounts. Never use in production.');
}

main()
  .catch((e) => {
    console.error('❌ Seed failed:', e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });

import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module.js';
import { configureApp, productionConfigProblems } from './app.setup.js';

async function bootstrap() {
  if (process.env.NODE_ENV === 'production') {
    const problems = productionConfigProblems();
    if (problems.length) throw new Error('FATAL: unsafe production configuration:\n - ' + problems.join('\n - '));
  }

  const app = await NestFactory.create(AppModule);

  configureApp(app);

  const port = process.env.API_PORT || 3000;
  await app.listen(port);
  console.log(`🔐 EncryptUs API running on http://localhost:${port}`);
}
bootstrap();

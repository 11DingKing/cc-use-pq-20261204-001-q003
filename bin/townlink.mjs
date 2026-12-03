import { check, InputError, instant, readRequest, words } from '../lib/input.mjs';
import { execute, usage } from '../lib/service.mjs';

function parse(args) {
  let file = 'townlink.sqlite';
  let at = Date.now();
  const flags = new Set();
  let index = 0;
  while (['--db', '--at'].includes(args[index])) {
    const option = args[index++];
    check(!flags.has(option), 'duplicate_option', option + ' 只可出现一次');
    flags.add(option);
    const value = args[index++];
    if (option === '--db') file = words(value, '--db', 1024);
    else at = instant(value, '--at');
  }
  const command = args[index];
  check(args.length === index + 1 && Object.hasOwn(usage, command), 'bad_command', '使用 --help 查看有效命令');
  return { file, at, command };
}

const args = process.argv.slice(2);
try {
  if (args.length === 0 || (args.length === 1 && args[0] === '--help')) {
    console.log('用法  node bin/townlink.mjs [--db 数据库] [--at UTC] 命令 < request.json');
    for (const [command, description] of Object.entries(usage)) {
      console.log('  ' + command.padEnd(19) + description);
    }
  } else {
    const options = parse(args);
    const raw = await readRequest(process.stdin);
    console.log(JSON.stringify(execute(options.file, options.command, raw, options.at)));
  }
} catch (error) {
  const input = error instanceof InputError;
  console.error(JSON.stringify({ error: input ? error.code : 'operation_failed',
    message: input ? error.message : '本地数据处理失败' }));
  process.exitCode = input ? 2 : 1;
}

#!/usr/bin/env node
// The executable of the conformance command.
//
// It runs whenever it is loaded and decides nothing by its own file name: a
// package manager installs a command as a link under another name, and a
// program that looked at the name it was started under would then do nothing.

import { run } from './cli';

const NAME = 'cardanowall-sdk-conformance';

const complain = (text: string): void => {
  process.stderr.write(`${NAME}: ${text}\n`);
};

// Nobody reads the pipe any more, or the disk is full. Without a listener the
// process would end with 1, which is a verdict.
let unwritten: Error | null = null;
process.stdout.on('error', (error) => (unwritten ??= error));

run(process.argv.slice(2), {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
})
  .catch((e: unknown) => {
    complain(String(e));
    return 4;
  })
  .then((code) => {
    // The report may still be on its way into a pipe: leave once it is out.
    // The exit code speaks of a report only when it got there.
    process.stdout.write('', (error) => {
      const failure = unwritten ?? error;
      if (failure) complain(`the output could not be written: ${failure.message}`);
      process.exit(failure ? 4 : code);
    });
  });

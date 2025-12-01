import itertools

filtered = [
    'generic/shell_bind_tcp', 'generic/shell_reverse_tcp', 'generic/ssh/interact',
    'generic/tight_loop', 'linux/x86/chmod', 'linux/x86/exec',
    'linux/x86/metsvc_bind_tcp', 'linux/x86/metsvc_reverse_tcp', 'linux/x86/read_file',
    'linux/x86/shell/bind_nonx_tcp', 'linux/x86/shell/bind_tcp', 'linux/x86/shell/bind_tcp_uuid',
    'linux/x86/shell/reverse_nonx_tcp', 'linux/x86/shell/reverse_tcp', 'linux/x86/shell/reverse_tcp_uuid',
    'linux/x86/shell_bind_tcp', 'linux/x86/shell_bind_tcp_random_port', 'linux/x86/shell_reverse_tcp'
]

reverse_shells = []
bind_shells = []

for p in filtered:
    if 'reverse' in p:
        reverse_shells.append(p)
    elif 'bind' in p:
        bind_shells.append(p)

prioritized = []
for r, b in itertools.zip_longest(reverse_shells, bind_shells):
    if r: prioritized.append(r)
    if b: prioritized.append(b)

print('Full order:')
for i, p in enumerate(prioritized):
    print(f'{i+1}. {p}')

target = 'linux/x86/shell/bind_tcp'
print(f'\n{target} is at position: {prioritized.index(target) + 1}')

import type { ICredentialType, INodeProperties } from 'n8n-workflow';

export class AesDecodeApi implements ICredentialType {
	name = 'aesDecodeApi';
	displayName = 'AES Decode API';
	documentationUrl = 'https://example.com/docs/aes-decode';

	properties: INodeProperties[] = [
		{
			displayName: 'Code',
			name: 'code',
			type: 'string',
			typeOptions: {
				password: false,
			},
			default: '',
			description: 'AES key (UTF-8 string) used for decryption',
		},
	];
}

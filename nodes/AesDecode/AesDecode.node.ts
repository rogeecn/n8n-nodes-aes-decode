import * as CryptoJS from 'crypto-js';
import type {
	IExecuteFunctions,
	INodeExecutionData,
	INodeType,
	INodeTypeDescription,
} from 'n8n-workflow';
import { NodeConnectionType, NodeOperationError } from 'n8n-workflow';

export class AesDecode implements INodeType {
	description: INodeTypeDescription = {
		displayName: 'AES Decode',
		name: 'aesDecode',
		group: ['transform'],
		version: 1,
		description: 'Decrypt AES-ECB/PKCS7 with given code and data',
		defaults: {
			name: 'AES Decode',
		},
		inputs: [NodeConnectionType.Main],
		outputs: [NodeConnectionType.Main],
		usableAsTool: true,
		icon: 'file:decode.svg',
		credentials: [
			{
				name: 'aesDecodeApi',
				required: true,
			},
		],
		properties: [
			{
				displayName: 'Data',
				name: 'data',
				type: 'string',
				typeOptions: {
					rows: 4,
				},
				default: '',
				required: true,
				placeholder: 'Base64 encrypted data',
				description: 'Base64-encoded ciphertext to decrypt',
			},
		],
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const items = this.getInputData();

		for (let itemIndex = 0; itemIndex < items.length; itemIndex++) {
			try {
				const data = this.getNodeParameter('data', itemIndex, '') as string;
				const creds = await this.getCredentials('aesDecodeApi');
				const code = (creds?.code as string) || '';

				if (!code) {
					throw new NodeOperationError(this.getNode(), 'Missing credential code. Please configure AES Decode API credentials.', { itemIndex });
				}
				if (!data) {
					throw new NodeOperationError(this.getNode(), 'Parameter "data" is required.', { itemIndex });
				}

				// Perform AES-ECB decryption with PKCS7 padding as in decode.js
				const parsedKey = CryptoJS.enc.Utf8.parse(code);
				const decrypted = CryptoJS.AES.decrypt(data, parsedKey, {
					mode: CryptoJS.mode.ECB,
					padding: CryptoJS.pad.Pkcs7,
				});
				const decryptedText = decrypted.toString(CryptoJS.enc.Utf8);

				const item = items[itemIndex]

				// Try to parse JSON if possible without failing the node
				try {
					if (decryptedText) {
						item.json.parse = JSON.parse(decryptedText);
					}
				} catch (_ignore) {
					// not JSON; ignore
				}
			} catch (error) {
				if (this.continueOnFail()) {
					const errMsg = error instanceof Error ? error.message : String(error);
					items[itemIndex] = {
						json: { error: errMsg },
						pairedItem: itemIndex,
					};
					continue;
				}
				if ((error as any).context) {
					(error as any).context.itemIndex = itemIndex;
					throw error;
				}
				throw new NodeOperationError(this.getNode(), error as Error, { itemIndex });
			}
		}

		return [items];
	}
}

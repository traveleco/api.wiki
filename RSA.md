# RSA签名、验签类库

## java 代码
```java
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.Cipher;
public class RSA {
      public static final String  SIGN_ALGORITHMS = "SHA1WithRSA";
      private final static Logger log =Logger.getLogger(RSA.class);

      /**
      * RSA签名
      * @param content 待签名数据
      * @param privateKey 商户私钥
      * @param input_charset 编码格式
      * @return 签名值
      */
      public static String sign(String content, String privateKey, String input_charset)
      {
          try
          {
              PKCS8EncodedKeySpec priPKCS8    = new PKCS8EncodedKeySpec( Base64.decode(privateKey) );
              KeyFactory keyf                 = KeyFactory.getInstance("RSA");
              PrivateKey priKey               = keyf.generatePrivate(priPKCS8);

              java.security.Signature signature = java.security.Signature
                  .getInstance(SIGN_ALGORITHMS);

              signature.initSign(priKey);
              signature.update( content.getBytes(input_charset) );

              byte[] signed = signature.sign();

              return Base64.encode(signed);
          }
          catch (Exception e)
          {
              log.error(e.getMessage(), e);
          }

          return null;
      }

      /**
      * RSA验签名检查
      * @param content 待签名数据
      * @param sign 签名值
      * @param ali_public_key 支付宝公钥
      * @param input_charset 编码格式
      * @return 布尔值
      */
      public static boolean verify(String content, String sign, String ali_public_key, String input_charset)
      {
          try
          {
              KeyFactory keyFactory = KeyFactory.getInstance("RSA");
              byte[] encodedKey = Base64.decode(ali_public_key);
              PublicKey pubKey = keyFactory.generatePublic(new X509EncodedKeySpec(encodedKey));


              java.security.Signature signature = java.security.Signature
              .getInstance(SIGN_ALGORITHMS);

              signature.initVerify(pubKey);
              signature.update( content.getBytes(input_charset) );

              boolean bverify = signature.verify( Base64.decode(sign) );
              return bverify;

          }
          catch (Exception e)
          {
              log.error(e.getMessage(), e);
          }

          return false;
      }

      /**
      * 解密
      * @param content 密文
      * @param private_key 商户私钥
      * @param input_charset 编码格式
      * @return 解密后的字符串
      */
      public static String decrypt(String content, String private_key, String input_charset) throws Exception {
          PrivateKey prikey = getPrivateKey(private_key);

          Cipher cipher = Cipher.getInstance("RSA");
          cipher.init(Cipher.DECRYPT_MODE, prikey);

          InputStream ins = new ByteArrayInputStream(Base64.decode(content));
          ByteArrayOutputStream writer = new ByteArrayOutputStream();
          //rsa解密的字节大小最多是128，将需要解密的内容，按128位拆开解密
          byte[] buf = new byte[128];
          int bufl;

          while ((bufl = ins.read(buf)) != -1) {
              byte[] block = null;

              if (buf.length == bufl) {
                  block = buf;
              } else {
                  block = new byte[bufl];
                  for (int i = 0; i < bufl; i++) {
                      block[i] = buf[i];
                  }
              }

              writer.write(cipher.doFinal(block));
          }

          return new String(writer.toByteArray(), input_charset);
      }


      /**
      * 得到私钥
      * @param key 密钥字符串（经过base64编码）
      * @throws Exception
      */
      public static PrivateKey getPrivateKey(String key) throws Exception {

          byte[] keyBytes;

          keyBytes = Base64.decode(key);

          PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(keyBytes);

          KeyFactory keyFactory = KeyFactory.getInstance("RSA");

          PrivateKey privateKey = keyFactory.generatePrivate(keySpec);

          return privateKey;
      }


      /**
      * RSA签名
      * @param content 待签名数据
      * @param privateKey 商户私钥
      * @param input_charset 编码格式
      * @return 签名值
      */
          public static String sign(Map<String, String> params, String privateKey, String charset)  {
              String signContent = getSignContent(params);
              return sign(signContent, charset, privateKey);
          }

          /**
          * RSA验签名检查
          * @param params 待签名数据
          * @param ali_public_key 支付宝公钥
          * @param input_charset 编码格式
          * @return 布尔值
          */
             public static boolean verify(Map<String, String> params, String publicKey,
                                            String charset)   {
                 String sign = params.get("sign");
                 String content = getSignCheckContent(params);

                 return verify(content, charset, publicKey, sign);
             }


             public static String getSignCheckContent(Map<String, String> params) {
                  if (params == null) {
                      return null;
                  }

                  params.remove("sign");
                  params.remove("sign_type");

                  StringBuilder content = new StringBuilder();
                  List<String> keys = new ArrayList<String>(params.keySet());
                  Collections.sort(keys);

                  for (int i = 0; i < keys.size(); i++) {
                      String key = keys.get(i);
                      String value = params.get(key);
                      content.append((i == 0 ? "" : "&") + key + "=" + value);
                  }

                  return content.toString();
              }


      public static String getSignContent(Map<String, String> sortedParams) {
      StringBuilder content = new StringBuilder();
      List<String> keys = new ArrayList<String>(sortedParams.keySet());
      Collections.sort(keys);
      int index = 0;
      for (String key : keys) {
          String value = sortedParams.get(key);
          if (StringUtils.areNotEmpty(key, value)) {
              content.append(index == 0 ? "" : "&").append(key).append("=").append(value);
              index++;
          }
      }
      return content.toString();
  }

}
```


## php 代码
```php
function sign($data){
    $p = openssl_pkey_get_private(file_get_contents('private.pem'));
    openssl_sign($data, $signature, $p);
    openssl_free_key($p);
    return bin2hex($signature);
}



function verify($data, $sign){
    $p = openssl_pkey_get_public(file_get_contents('public.pem'));
    $verify = openssl_verify($data, hex2bin($sign), $p);
    openssl_free_key($p);
    return $verify > 0;

}
```

## c# 代码
```
public class RSA
   {

       /// <summary>
       /// 签名
       /// </summary>
       /// <param name="content">需要签名的内容</param>
       /// <param name="privateKey">私钥</param>
       /// <param name="input_charset">编码格式</param>
       /// <returns></returns>
       public static string Sign(IDictionary<string, string> parameters, string privateKey, string input_charset)
       {
           string signContent = GetSignContent(parameters);
           return RSASignCharSet(signContent, privateKey, input_charset);
       }

        /// <summary>
        /// 获取签名验证结果
        /// </summary>
        /// <param name="parameters">参数</param>
        /// <param name="publicKey">公钥</param>
        /// <param name="charset">字符集编码</param>
        /// <returns></returns>
        public static bool Verify(Dictionary<string, string> parameters, string publicKey, string charset)
        {
            Dictionary<string, string> sPara = new Dictionary<string, string>();

            string sign = parameters["sign"];

            //过滤空值、sign与sign_type参数
            sPara = FilterPara(parameters);

            //获取待签名字符串
            string preSignStr = GetSignContent(sPara);

            return Verify(preSignStr, sign, publicKey, charset);

        }

       /// <summary>
       /// 签名
       /// </summary>
       /// <param name="content">需要签名的内容</param>
       /// <param name="privateKey">私钥</param>
       /// <param name="input_charset">编码格式</param>
       /// <returns></returns>
       public static string Sign(string content, string privateKey, string input_charset)
       {
           return RSASignCharSet(content, privateKey, input_charset);
       }

       public static string RSASignCharSet(string data, string privateKey, string charset)
       {
           RSACryptoServiceProvider rsaCsp = LoadCertificateString(privateKey);
           byte[] dataBytes = null;
           if (string.IsNullOrEmpty(charset))
           {
               dataBytes = Encoding.UTF8.GetBytes(data);
           }
           else
           {
               dataBytes = Encoding.GetEncoding(charset).GetBytes(data);
           }

           byte[] signatureBytes = rsaCsp.SignData(dataBytes, "SHA1");

           return Convert.ToBase64String(signatureBytes);
       }

       /// <summary>
       /// 除去数组中的空值和签名参数
       /// </summary>
       /// <param name="dicArrayPre">过滤前的参数组</param>
       /// <returns>过滤后的参数组</returns>
       public static Dictionary<string, string> FilterPara(Dictionary<string, string> dicArrayPre)
       {
           Dictionary<string, string> dicArray = new Dictionary<string, string>();
           foreach (KeyValuePair<string, string> temp in dicArrayPre)
           {
               if (temp.Key.ToLower() != "sign" && temp.Key.ToLower() != "sign_type" && temp.Value != "" && temp.Value != null)
               {
                   dicArray.Add(temp.Key, temp.Value);

               }
           }

           return dicArray;
       }
       public static string GetSignContent(IDictionary<string, string> parameters)
       {
           // 第一步：把字典按Key的字母顺序排序
           IDictionary<string, string> sortedParams = new SortedDictionary<string, string>(parameters, StringComparer.Ordinal);

           // 第二步：把所有参数名和参数值串在一起
           StringBuilder builder = new StringBuilder();
           foreach (KeyValuePair<string, string> temp in sortedParams)
           {
               if (!string.IsNullOrEmpty(temp.Key) && !string.IsNullOrEmpty(temp.Value))
               {
                   builder.Append(temp.Key).Append("=").Append(temp.Value).Append("&");
               }
           }
           if (builder.Length > 0)
           {
               builder.Remove(builder.Length - 1, 1);
           }
           return builder.ToString();
       }

       private static RSACryptoServiceProvider LoadCertificateString(string strKey)
       {
           byte[] data = null;
           //读取带
           //ata = Encoding.Default.GetBytes(strKey);
           data = Convert.FromBase64String(strKey);
           //data = GetPem("RSA PRIVATE KEY", data);
           try
           {
               RSACryptoServiceProvider rsa = DecodeRSAPrivateKey(data);
               return rsa;
           }
           catch (Exception ex)
           {
               //    throw new AopException("EncryptContent = woshihaoren,zheshiyigeceshi,wanerde", ex);
           }
           return null;
       }

       private static RSACryptoServiceProvider LoadCertificateFile(string filename)
       {
           using (System.IO.FileStream fs = System.IO.File.OpenRead(filename))
           {
               byte[] data = new byte[fs.Length];
               byte[] res = null;
               fs.Read(data, 0, data.Length);
               if (data[0] != 0x30)
               {
                   res = GetPem("RSA PRIVATE KEY", data);
               }
               try
               {
                   RSACryptoServiceProvider rsa = DecodeRSAPrivateKey(res);
                   return rsa;
               }
               catch (Exception ex)
               {
               }
               return null;
           }
       }



       private static byte[] GetPem(string type, byte[] data)
       {
           string pem = Encoding.UTF8.GetString(data);
           string header = String.Format("-----BEGIN {0}-----\\n", type);
           string footer = String.Format("-----END {0}-----", type);
           int start = pem.IndexOf(header) + header.Length;
           int end = pem.IndexOf(footer, start);
           string base64 = pem.Substring(start, (end - start));

           return Convert.FromBase64String(base64);
       }

       /// <summary>
       /// 获取返回时的签名验证结果
       /// </summary>
       /// <param name="parameters">参数</param>
       /// <param name="sign">签名</param>
       /// <param name="publicKey">公钥</param>
       /// <param name="charset">字符集编码</param>
       /// <param name="signType">签名算法类型</param>
       /// <returns></returns>
       public static bool Verify(Dictionary<string, string> parameters, string sign, string publicKey, string charset)
       {
           Dictionary<string, string> sPara = new Dictionary<string, string>();

           //过滤空值、sign与sign_type参数
           sPara = FilterPara(parameters);

           //获取待签名字符串
           string preSignStr = GetSignContent(sPara);

           return Verify(preSignStr, sign, publicKey, charset);

       }

       /// <summary>
       /// 验证签名
       /// </summary>
       /// <param name="content">需要验证的内容</param>
       /// <param name="signedString">签名结果</param>
       /// <param name="publicKey">公钥</param>
       /// <param name="input_charset">编码格式</param>
       /// <returns></returns>
       public static bool Verify(string content, string signedString, string publicKey, string input_charset)
       {
           bool result = false;

           Encoding code = Encoding.GetEncoding(input_charset);
           byte[] Data = code.GetBytes(content);
           byte[] data = Convert.FromBase64String(signedString);
           RSAParameters paraPub = ConvertFromPublicKey(publicKey);
           RSACryptoServiceProvider rsaPub = new RSACryptoServiceProvider();
           rsaPub.ImportParameters(paraPub);

           SHA1 sh = new SHA1CryptoServiceProvider();
           result = rsaPub.VerifyData(Data, sh, data);
           return result;
       }

       /// <summary>
       /// 用RSA解密
       /// </summary>
       /// <param name="resData">待解密字符串</param>
       /// <param name="privateKey">私钥</param>
       /// <param name="input_charset">编码格式</param>
       /// <returns>解密结果</returns>
       public static string decryptData(string resData, string privateKey, string input_charset)
       {
           byte[] DataToDecrypt = Convert.FromBase64String(resData);
           List<byte> result = new List<byte>();

           for (int j = 0; j < DataToDecrypt.Length / 128; j++)
           {
               byte[] buf = new byte[128];
               for (int i = 0; i < 128; i++)
               {
                   buf[i] = DataToDecrypt[i + 128 * j];
               }
               result.AddRange(decrypt(buf, privateKey, input_charset));
           }
           byte[] source = result.ToArray();
           char[] asciiChars = new char[Encoding.GetEncoding(input_charset).GetCharCount(source, 0, source.Length)];
           Encoding.GetEncoding(input_charset).GetChars(source, 0, source.Length, asciiChars, 0);
           return new string(asciiChars);
       }

       private static byte[] decrypt(byte[] data, string privateKey, string input_charset)
       {
           RSACryptoServiceProvider rsa = DecodePemPrivateKey(privateKey);
           SHA1 sh = new SHA1CryptoServiceProvider();
           return rsa.Decrypt(data, false);
       }

       /// <summary>
       /// 解析java生成的pem文件私钥
       /// </summary>
       /// <param name="pemstr"></param>
       /// <returns></returns>
       private static RSACryptoServiceProvider DecodePemPrivateKey(String pemstr)
       {
           byte[] pkcs8privatekey;
           pkcs8privatekey = Convert.FromBase64String(pemstr);
           if (pkcs8privatekey != null)
           {

               RSACryptoServiceProvider rsa = DecodePrivateKeyInfo(pkcs8privatekey);
               return rsa;
           }
           else
               return null;
       }

       private static RSACryptoServiceProvider DecodePrivateKeyInfo(byte[] pkcs8)
       {

           byte[] SeqOID = { 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00 };
           byte[] seq = new byte[15];

           MemoryStream mem = new MemoryStream(pkcs8);
           int lenstream = (int)mem.Length;
           BinaryReader binr = new BinaryReader(mem);    //wrap Memory Stream with BinaryReader for easy reading
           byte bt = 0;
           ushort twobytes = 0;

           try
           {

               twobytes = binr.ReadUInt16();
               if (twobytes == 0x8130)	//data read as little endian order (actual data order for Sequence is 30 81)
                   binr.ReadByte();	//advance 1 byte
               else if (twobytes == 0x8230)
                   binr.ReadInt16();	//advance 2 bytes
               else
                   return null;


               bt = binr.ReadByte();
               if (bt != 0x02)
                   return null;

               twobytes = binr.ReadUInt16();

               if (twobytes != 0x0001)
                   return null;

               seq = binr.ReadBytes(15);		//read the Sequence OID
               if (!CompareBytearrays(seq, SeqOID))	//make sure Sequence for OID is correct
                   return null;

               bt = binr.ReadByte();
               if (bt != 0x04)	//expect an Octet string
                   return null;

               bt = binr.ReadByte();		//read next byte, or next 2 bytes is  0x81 or 0x82; otherwise bt is the byte count
               if (bt == 0x81)
                   binr.ReadByte();
               else
                   if (bt == 0x82)
                   binr.ReadUInt16();
               //------ at this stage, the remaining sequence should be the RSA private key

               byte[] rsaprivkey = binr.ReadBytes((int)(lenstream - mem.Position));
               RSACryptoServiceProvider rsacsp = DecodeRSAPrivateKey(rsaprivkey);
               return rsacsp;
           }

           catch (Exception)
           {
               return null;
           }

           finally { binr.Close(); }

       }


       private static bool CompareBytearrays(byte[] a, byte[] b)
       {
           if (a.Length != b.Length)
               return false;
           int i = 0;
           foreach (byte c in a)
           {
               if (c != b[i])
                   return false;
               i++;
           }
           return true;
       }

       private static RSACryptoServiceProvider DecodeRSAPrivateKey(byte[] privkey)
       {
           byte[] MODULUS, E, D, P, Q, DP, DQ, IQ;

           // ---------  Set up stream to decode the asn.1 encoded RSA private key  ------
           MemoryStream mem = new MemoryStream(privkey);
           BinaryReader binr = new BinaryReader(mem);    //wrap Memory Stream with BinaryReader for easy reading
           byte bt = 0;
           ushort twobytes = 0;
           int elems = 0;
           try
           {
               twobytes = binr.ReadUInt16();
               if (twobytes == 0x8130)	//data read as little endian order (actual data order for Sequence is 30 81)
                   binr.ReadByte();	//advance 1 byte
               else if (twobytes == 0x8230)
                   binr.ReadInt16();	//advance 2 bytes
               else
                   return null;

               twobytes = binr.ReadUInt16();
               if (twobytes != 0x0102)	//version number
                   return null;
               bt = binr.ReadByte();
               if (bt != 0x00)
                   return null;


               //------  all private key components are Integer sequences ----
               elems = GetIntegerSize(binr);
               MODULUS = binr.ReadBytes(elems);

               elems = GetIntegerSize(binr);
               E = binr.ReadBytes(elems);

               elems = GetIntegerSize(binr);
               D = binr.ReadBytes(elems);

               elems = GetIntegerSize(binr);
               P = binr.ReadBytes(elems);

               elems = GetIntegerSize(binr);
               Q = binr.ReadBytes(elems);

               elems = GetIntegerSize(binr);
               DP = binr.ReadBytes(elems);

               elems = GetIntegerSize(binr);
               DQ = binr.ReadBytes(elems);

               elems = GetIntegerSize(binr);
               IQ = binr.ReadBytes(elems);

               // ------- create RSACryptoServiceProvider instance and initialize with public key -----
               RSACryptoServiceProvider RSA = new RSACryptoServiceProvider();
               RSAParameters RSAparams = new RSAParameters();
               RSAparams.Modulus = MODULUS;
               RSAparams.Exponent = E;
               RSAparams.D = D;
               RSAparams.P = P;
               RSAparams.Q = Q;
               RSAparams.DP = DP;
               RSAparams.DQ = DQ;
               RSAparams.InverseQ = IQ;
               RSA.ImportParameters(RSAparams);
               return RSA;
           }
           catch (Exception)
           {
               return null;
           }
           finally { binr.Close(); }
       }

       private static int GetIntegerSize(BinaryReader binr)
       {
           byte bt = 0;
           byte lowbyte = 0x00;
           byte highbyte = 0x00;
           int count = 0;
           bt = binr.ReadByte();
           if (bt != 0x02)		//expect integer
               return 0;
           bt = binr.ReadByte();

           if (bt == 0x81)
               count = binr.ReadByte();	// data size in next byte
           else
               if (bt == 0x82)
           {
               highbyte = binr.ReadByte(); // data size in next 2 bytes
               lowbyte = binr.ReadByte();
               byte[] modint = { lowbyte, highbyte, 0x00, 0x00 };
               count = BitConverter.ToInt32(modint, 0);
           }
           else
           {
               count = bt;     // we already have the data size
           }



           while (binr.ReadByte() == 0x00)
           {	//remove high order zeros in data
               count -= 1;
           }
           binr.BaseStream.Seek(-1, SeekOrigin.Current);		//last ReadByte wasn't a removed zero, so back up a byte
           return count;
       }

       #region 解析.net 生成的Pem
       private static RSAParameters ConvertFromPublicKey(string pemFileConent)
       {

           byte[] keyData = Convert.FromBase64String(pemFileConent);
           if (keyData.Length < 162)
           {
               throw new ArgumentException("pem file content is incorrect.");
           }
           byte[] pemModulus = new byte[128];
           byte[] pemPublicExponent = new byte[3];
           Array.Copy(keyData, 29, pemModulus, 0, 128);
           Array.Copy(keyData, 159, pemPublicExponent, 0, 3);
           RSAParameters para = new RSAParameters();
           para.Modulus = pemModulus;
           para.Exponent = pemPublicExponent;
           return para;
       }

       private static RSAParameters ConvertFromPrivateKey(string pemFileConent)
       {
           byte[] keyData = Convert.FromBase64String(pemFileConent);
           if (keyData.Length < 609)
           {
               throw new ArgumentException("pem file content is incorrect.");
           }

           int index = 11;
           byte[] pemModulus = new byte[128];
           Array.Copy(keyData, index, pemModulus, 0, 128);

           index += 128;
           index += 2;//141
           byte[] pemPublicExponent = new byte[3];
           Array.Copy(keyData, index, pemPublicExponent, 0, 3);

           index += 3;
           index += 4;//148
           byte[] pemPrivateExponent = new byte[128];
           Array.Copy(keyData, index, pemPrivateExponent, 0, 128);

           index += 128;
           index += ((int)keyData[index + 1] == 64 ? 2 : 3);//279
           byte[] pemPrime1 = new byte[64];
           Array.Copy(keyData, index, pemPrime1, 0, 64);

           index += 64;
           index += ((int)keyData[index + 1] == 64 ? 2 : 3);//346
           byte[] pemPrime2 = new byte[64];
           Array.Copy(keyData, index, pemPrime2, 0, 64);

           index += 64;
           index += ((int)keyData[index + 1] == 64 ? 2 : 3);//412/413
           byte[] pemExponent1 = new byte[64];
           Array.Copy(keyData, index, pemExponent1, 0, 64);

           index += 64;
           index += ((int)keyData[index + 1] == 64 ? 2 : 3);//479/480
           byte[] pemExponent2 = new byte[64];
           Array.Copy(keyData, index, pemExponent2, 0, 64);

           index += 64;
           index += ((int)keyData[index + 1] == 64 ? 2 : 3);//545/546
           byte[] pemCoefficient = new byte[64];
           Array.Copy(keyData, index, pemCoefficient, 0, 64);

           RSAParameters para = new RSAParameters();
           para.Modulus = pemModulus;
           para.Exponent = pemPublicExponent;
           para.D = pemPrivateExponent;
           para.P = pemPrime1;
           para.Q = pemPrime2;
           para.DP = pemExponent1;
           para.DQ = pemExponent2;
           para.InverseQ = pemCoefficient;
           return para;
       }
       #endregion

   }
```

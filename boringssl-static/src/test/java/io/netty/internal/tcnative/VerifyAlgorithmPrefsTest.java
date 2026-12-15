/*
 * Copyright 2026 The Netty Project
 *
 * The Netty Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.netty.internal.tcnative;

import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

public class VerifyAlgorithmPrefsTest extends AbstractNativeTest {

    // SignatureScheme values, see https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml
    // They are not taken from AsyncSSLPrivateKeyMethod, as its constants can only be read once the native library is
    // loaded, which happens after the fields of this class are initialized.
    private static final int ECDSA_SECP256R1_SHA256 = 0x0403;
    private static final int RSA_PSS_RSAE_SHA256 = 0x0804;
    private static final int ML_DSA_44 = 0x0904;
    private static final int[] ML_DSA_PREFS = { ML_DSA_44, ECDSA_SECP256R1_SHA256, RSA_PSS_RSAE_SHA256 };
    // Excludes ML-DSA, which BoringSSL accepts by default.
    private static final int[] CLASSICAL_PREFS = { ECDSA_SECP256R1_SHA256, RSA_PSS_RSAE_SHA256 };

    private static final String NO_COMMON_SIGNATURE_ALGORITHMS = "NO_COMMON_SIGNATURE_ALGORITHMS";

    // Self-signed ML-DSA-44 certificate for CN=localhost, valid until 2126.
    // The key is the seed-only PKCS#8 encoding.
    private static final String ML_DSA_CERT = "-----BEGIN CERTIFICATE-----\n"
            + "MIIPizCCBgGgAwIBAgIUN/e+XfkRRt97Z3jsj9bSyAkpLb0wCwYJYIZIAWUDBAMR\n"
            + "MBQxEjAQBgNVBAMMCWxvY2FsaG9zdDAgFw0yNjEyMDkwNzIyMzZaGA8yMTI2MTEx\n"
            + "NTA3MjIzNlowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIFMjALBglghkgBZQMEAxED\n"
            + "ggUhAK14NPryVXVB0Er4cSsWe+kdzfhpxMPr5JdINsUGKVPKFA0GWtsTDcSmarI/\n"
            + "KXDYBn8iFZKMpL4mzD2ps4cWkTDKrIRnYKhJP4oGqE7YdzCE0OkYlOBHCLMnFO/K\n"
            + "4iarag3TwAJaJaGV7LVzZn0OOcYTzEQp/E7Kn6hdyRRq8fuUAx9J7qJwmmYUUMCV\n"
            + "5LR+cPAAcgzgLhXTKWHSG97BMu6ZFl0ZE2xzmk/1shO9ZSH69DCT3i19kkKbi3zR\n"
            + "CUqRGooV9zN9Bl814QPfur2U9NSeVhHgo95nzTDaKMbu1EGaOhiiMrMPTp7oz+xv\n"
            + "9r+woW0sgV0hlHBqIQdsjPALbtABMWwk7iFbRVf/X6TCLyFr7DK/Bhk46vSjJpiF\n"
            + "/mdjjOvUVa9jGYFvJH7rPF1i9LrbYBplhyNq9nBViKWHKHacoSw53mg3D2jGD2SI\n"
            + "KqiFY2c0YXt99d9EalAPFghUIQaP12cfhHdtIOOMRiis3Hg3cHtSpjmoRE2y9AJN\n"
            + "/tJD/P5ZYG1u+6uKHpf3bG4h83buxAXnziYf948eqpKatht70L4dRotuVX8k/a7n\n"
            + "o2h21alQ2Sv0lrrwLGdRx8nyFs9nz0p48H270CNtus5Sd5sLXCa9ySKNzJVtBlNO\n"
            + "MjD+8qS8+pwbRz4V7c3eG6G3jROQLNwcDLG3j3Ami98BMT6ncLdK9hIBxRTxGdE0\n"
            + "LDO4PRZiY7R68IA2bc5qg/qHzuGjfuUxwwiIkE4ru7bGT7vK+yhRsnbsx7+VIVE7\n"
            + "gDtffGa2dpU/Tr0l//lP+0OsuazDM95tvjblnx5Amt7cyMo9CJuY0dbscJp0B3gW\n"
            + "bd6z+P+4n9CRt36UXpsapdA7Vpy7KY3CFoyzeS25/11BbG7Kqoa1c8hrbbTFddJD\n"
            + "sGwML586Hzcni3SNDi+ZErADda0s8C7/+vIqf1/Og8V66Rg+ozxpnA6InR4sF1PQ\n"
            + "2Hf6twdFw1GALgQdGav35BM0TgjXUKQa+1dcWxdFBazvoe9glS8Zpb0g2lLKb5G0\n"
            + "NXCtE/ABMCttLtacfUDB90WoXPWb9/zo66a3z8YLgcP+v7ogpzI251l2C4BLchA/\n"
            + "Sdb4KzIMy+6Wt3CwAEy9v6srkxv+oREYcfuLDqbfqD01y9rFlVwDWs6fEnZmHxXA\n"
            + "270/5sKkIlk4SLC6XUd8Y39vT0pN1RT6BI5HzJMF5y/PTpJcApYYE0EWKsygm9Ik\n"
            + "nxsY4ZTW6jS9nqjSINU+wya/SoXNTReyGPy8slneC44HrNQrz4nXRs5krtuesgJU\n"
            + "27qoBma5IYT/6OpboeXd4R4JRM7z4oXBvIVI5pyf2Xl6WxMjm++r7L/VMWQU6wjf\n"
            + "1l7otZmDpw8tyvNhQJzgs1qt2cvOqJPR4jg5s9KIp+E/2irby1hcScdM+BqVF7yo\n"
            + "xnEiNXBCRZlsy+O+E8A5YPGyqau3/7jnfGsPeYaZ5/ggGRv+pXi7jWgGoX2YbGb2\n"
            + "BOPzfDQ1i+EUpsC2d3WvRmz02qYtAQGJ9gKtYUdWu8u9ewm6pISsoD2B5EdBmDh8\n"
            + "mRkOMNlJD3FPyNgq0Rg5j+U6Kw7pArTkwAAHbiTYvBCFpaKQT7nWDfC3T7F3v4F1\n"
            + "A50ze6WoD/7oia+TMfB/8V6od3SSvAcbycLYap/n5j2MBBqY+O8ZwJTxj5lyM5Xu\n"
            + "+Y9Z+EZAKq8pSPs7OYJKisq3VWEiuXBawpOQFzATIgitOSOhjZL8tB16SkAuFWE0\n"
            + "0N2jNBv+j/KIIIVDm2eYlRxqR8ajUzBRMB0GA1UdDgQWBBQq78CZCVWQfyXHKCJW\n"
            + "4RdumxgF9TAfBgNVHSMEGDAWgBQq78CZCVWQfyXHKCJW4RdumxgF9TAPBgNVHRMB\n"
            + "Af8EBTADAQH/MAsGCWCGSAFlAwQDEQOCCXUAZgD6YGjMbZxkgev6rW8DVKklh05Z\n"
            + "MoUMA4fFU6u6qoDRzY1HcB23xIFeSL8JWYRlfgxpQGA4vVHUcJlfPZ4lenqwDKDT\n"
            + "VDzV/OAcC/GbBJOLj+FR4Im8r6VjmHjAQ1sG7cISU3ttTFuIc+YZ/idZg05074qH\n"
            + "m8LeZMtXgNnzb34HH3xd1oWT+3BdW+s3iDfpTs8N5gpp/wclRcxTcjdEvGbRr/hL\n"
            + "YC3FxU4afggot/mkzeRAaswkBOJI/RSDs8G6fArU6Y6kLBo/dCbWaUZJnrvzvo+K\n"
            + "7HwqtiTPwaUm2V0YZgm5d7Byat5DxETECfePZg8HePYBiIf4bnLY/Sz0a8ZSbdph\n"
            + "S/LjzsNjI6h97wxO/aAh7y9gnsDCT+FvUoBKtO5LEQt3qUYc3MTX9TIOSzBjPPp1\n"
            + "O19MhA2fj99lHgfWPcXEDbl+8vnGEBkMP0Ykt6lKo1S7E4O/Ca5S2UKtlACqpqJJ\n"
            + "G0TIk7fzUNM5aiXreCRayGzbqwOXdlER2ubjuGZXsY4RcTcAcyVKJbzDCyFOjZsy\n"
            + "HGn9+XdGXjpg21hO1bigZ21auTOXZii0qrv/7Mmj12/QW00Nwhdp3Wz7urWk+ueo\n"
            + "WMwcuSGOc/5z6pEgqiX+q38kWRHmPkgR+r1thuO2X8qqNrWL4aPa3Qw6DTIItimy\n"
            + "GtNkbzdF3G5QYpBs32i8I0PPI+hz00kKyNSfojVIMo8czHCtyj3hoZhCUQmq1hAk\n"
            + "mgOCQe7uiHKm/oFUybqouqVE5jl2A+RpvrQLBMP/agsEaZmM2BeyrWA7dYSgYU8x\n"
            + "U2a48atYIU0ezWWllZd+iIGFc813jf1hxdD1RsWgT7uDKa/uVVfWhLmPOj1s/Fj+\n"
            + "RY0a0UcmltsNIM81J0VR84oi8nldDJj+rZp5ZdHx22imnjSI56hmH76TdqMxOoxt\n"
            + "7PEz0Vkv2ojPZPv8QRoaDzxkQv3uPV4iSUkZZK00kWpIDa4zvaIV1C6Gegql+1e8\n"
            + "mV1bhU8bpvbcuHYL0n9LnwQou/mCjL9mURJNNVwcFPVjw5uszUbi4ETp5GNoiQ21\n"
            + "FMS/U6kdkNRLgfxGyvnob+RBrynXy/iYhx8BnVwVu+QxfptL0tTMowewQaCDOpjA\n"
            + "HCKPIPnI7434BNy0uKY6LbBn56pB9ywucFRk6+/uVc6zZca0RrzYiEk45A7M7+bQ\n"
            + "0KzIqJVsR25jS9a6wJM7VBJqKrox2WVqrZMT9tOQ9ytJAdVM4sblPxgB+mHtSTT+\n"
            + "poASKmFgykxvCoDbdwxcgi3Z3pDMl+6+7l8Ta2NZL3j2E7zzPidKGwympJSoFtcV\n"
            + "DXrUrhc5Qir0eoTBnGxy07ebhsTukfKHyAAd6/Ve4yfGH+4Wk3q3pWUJqSaIG3gD\n"
            + "gUfcGlin7EbictL7K3IIEXGOrFL8cdvW6qSAcX5yppR/cNbqb8ScoaiZ2tkzl7r4\n"
            + "VuVnfwigH8dwsYdvT8zSbrdlZp4rJTCvuc2UnFSFUJppJERZjW/ULH4qDXBkGN6T\n"
            + "GwJIPGK2SqFUglrcdx0rNPlwqTyferXUElXbrWdniTQ/PqQrEMVzsfLF9ak5RkU8\n"
            + "5dT/65hSi+pdccZLEnpqZKg092cnnaSDiGGSoZjW4p1bX8Om1Wj+xoeVuJfTiz3J\n"
            + "vOq+ndFRYrgjsLD0dqRq/jIh8Feq+QI5F3I5geZ8OddyGyyoZ5nY237C9iMlb5+u\n"
            + "WggvopvZP+T4dugKYv71dsYCRhYaON8kzSYawnzMc4PmoaRXKAZQ3yxRgHWgpEPt\n"
            + "EUTfXc1OurnFe8DdtVWLJzJcKz7fbTV8ZEo3aQgfnGGUfDY5xMMzunL7ynVTlLdR\n"
            + "T2uXp/1Pv7yjHeiljhFkrV1bkEh6bqikBDsW56AGhr4a/ghHV144S6dUBHRCgrMX\n"
            + "amfToY/0i3HkfNWv//YMRM8sdFwnS/+NbS4OX2qSfud/d+MY5LEKJ2fTDxjDjQbs\n"
            + "9bmLeZtK8mIqPgevf3Pqrhsm5T4tqJKqQri5ZKDQjhumqKTkvy7zbqSkOq6Iwsix\n"
            + "FEr1dXbl371TeEwElcW4CemBG4I+ozvXy/jnQmsWRm/Eez/W6kTT2PdFzFPVDTJk\n"
            + "v80sckslew+IJQDBnFLsUyICIXjHLOmhNEag0l+09htgOCmLfrDX8fYY/Uj1xqJK\n"
            + "IKoHVtGLt4HHbQE+elTGPAllJdMyBDKBGdsIdhqHBVCjO2eRBr+e4Ys4iBnk2Lhd\n"
            + "GWN7wngNYFc28cH7OqwsYNKAV1DTa3WKpyjGKp3fOZwVa0T4TUV9/dojM3CuexXr\n"
            + "SrPR7LeDlfjMqWmB6XZAzNC136Li5wINhOQRZsvfqi9ReSZvrDSNSs7Sx2k0FPTy\n"
            + "m81v51NlY0P5Uw0UmhnvS11X46bnRDK0DamxLe5e4KqiXrzSIgW7W9aXgFJlTFEd\n"
            + "Wygxm9jfFP9jgvVAd0Uqv5jK++pTU/sqVxUHivMTTP8wMXUFQp9G31zGZIz6dgHC\n"
            + "O/474d+zwCYmoZj0yS4Jm+3Bm5UYVkndE+ym7y6yOyRIBWiwMryzm/qJOo8lFUM8\n"
            + "dX/YdZ4w2kSwdjhOxTdqyobptXlB/4T+W/qa2gKykZEZ3Xq+dMKrv8oMGx/u6+5D\n"
            + "y0VeQ9m5Q16dps7vvbw233BB/LrkJM5sDKJjJoRCfSO73bclsU/LSlf2+kVMjRgg\n"
            + "X+aTiUX3+6//XUdAMtBVUKmX7SMRp4cnHGLlrov2hbram23CY2iYaxQgQ8uWX2Nj\n"
            + "yw1b6TfXdaoifjumheTcotQX1o/5GQ3P6Tsr4PXLfuIOxHQV3sjXRThkCABk64HB\n"
            + "wC0MyD3ztdE9Jr+0JHYEQmeb1TtHIWbTOvIu+XW2urfe9/0SNtuVC/qjFtCmYNjk\n"
            + "9GCEiPoI78HpPqHmwsrM2CxTWDI+zFrAUq66XcRmYoXrPjzNTCHBLco5JvIMMYJv\n"
            + "2n1WD6guGhAgrtcOYj9wFKoJdseFk2OX6EhafQm4h/JroCLqid5O2ciW5ou316hd\n"
            + "GGpo+4/ODws86CR9aXcvwa1hi9C/w58wnIhYT+A5YQH07IatKJPw44/og2W12sNI\n"
            + "nkb/4ZJ9I1iCB/p/yQ6mPb+eSv4BDuG3CCm9huDq+GNSbaJvkqYRnfi1FAwx/TMW\n"
            + "T+LpTvPYM/0+r1IXYX+AgpKWob3G0+Xr9wECFytYam50epKnvb/F0NTZ5/H6BAcJ\n"
            + "DRF7fY2anrjB5PUPPmakqbC5u9Pa3uD9AAAAAAAAAAAAAAAAAAAAAAAAAA4iMD0=\n"
            + "-----END CERTIFICATE-----\n";

    private static final String ML_DSA_KEY = "-----BEGIN PRIVATE KEY-----\n"
            + "MDQCAQAwCwYJYIZIAWUDBAMRBCKAIE97ydGuD/7P3UR8rBvbKJxQBO3kXqcX2Q5H\n"
            + "u45N9oN+\n"
            + "-----END PRIVATE KEY-----\n";

    // Self-signed certificate for CN=localhost, valid until 2126.
    private static final String RSA_CERT = "-----BEGIN CERTIFICATE-----\n"
            + "MIIDCzCCAfOgAwIBAgIUJWpRnT7xrBRXt5NcmJZTXVwC6YQwDQYJKoZIhvcNAQEL\n"
            + "BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTAyMTE5MTgxMloYDzIxMjYw\n"
            + "OTI3MTkxODEyWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwggEiMA0GCSqGSIb3DQEB\n"
            + "AQUAA4IBDwAwggEKAoIBAQC7KJ5dHrVOaK1Cb7Joo5O6pECdh7uRoeQmZ5TFMfMZ\n"
            + "bAxzrul3LFFlrRS88zYDkqaUdPWulR3bUmMhnsjzbtbHNqXAE3uTGrG40SADLLWs\n"
            + "mbziOXmg6FeEHngL8yGVmX+lTIfT6EGhtIQHy+1DsXZdAGeYwsGDodP0gp/E8SoT\n"
            + "j4b2rY7TXHe5EVf365EE6dOdfitg4fKCvX6AffQui6060QxKcCY3X1OUKWQT5d4m\n"
            + "ImnyTWZVceBTMS50PFFj0vCG/MBXrM1zfRzMexfdeDjBL2vUSSKm6fcGIQOnw8rH\n"
            + "uYNAbiYeV83t0ouxlyyHOrUK+T/XnTzULECy3kkh+o9fAgMBAAGjUzBRMB0GA1Ud\n"
            + "DgQWBBSqOyhNqmRoIsCoAow9NHXTV8WNXzAfBgNVHSMEGDAWgBSqOyhNqmRoIsCo\n"
            + "Aow9NHXTV8WNXzAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQAk\n"
            + "WG2yi4qNLHFoFvqwVX0a/w7t4HN/YXToaYsENIClqh5cCYH0RNH63lhyKTIAgc9d\n"
            + "v8j0HhMjnq0dXNlaHsW2NsxBG8ymza1mQ1iy0JXp2FwsmR5/4TYLQyoNizOvTcWG\n"
            + "Fa4yQdqZzOHTewdk9KIcJ/xQIF+dAEXN9/73gZmCjZlTKX63mi98RMQG5iGhyfaj\n"
            + "pu3r3Zwvcij4aEP+68OjK2QEMzi9Xqu3JQlEPdn7G6TgJYr2E2lxNFUV7HLLb2z/\n"
            + "PQThc+oA7pY3pU20ulnc2lGRDmOpzTte5CpeqnyXj84eCMQpSIU81s7ORMabNWGE\n"
            + "4plNfw7rB7n3hyYkXo3K\n"
            + "-----END CERTIFICATE-----\n";

    private static final String RSA_KEY = "-----BEGIN PRIVATE KEY-----\n"
            + "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7KJ5dHrVOaK1C\n"
            + "b7Joo5O6pECdh7uRoeQmZ5TFMfMZbAxzrul3LFFlrRS88zYDkqaUdPWulR3bUmMh\n"
            + "nsjzbtbHNqXAE3uTGrG40SADLLWsmbziOXmg6FeEHngL8yGVmX+lTIfT6EGhtIQH\n"
            + "y+1DsXZdAGeYwsGDodP0gp/E8SoTj4b2rY7TXHe5EVf365EE6dOdfitg4fKCvX6A\n"
            + "ffQui6060QxKcCY3X1OUKWQT5d4mImnyTWZVceBTMS50PFFj0vCG/MBXrM1zfRzM\n"
            + "exfdeDjBL2vUSSKm6fcGIQOnw8rHuYNAbiYeV83t0ouxlyyHOrUK+T/XnTzULECy\n"
            + "3kkh+o9fAgMBAAECggEAGBx8gmyhWO+dWpC/QEHKl2HvvRuua22a0ePIQ7tSoTTN\n"
            + "Sd3/z82S0vGAWXNPwxgSg8+pkws85HNxt/QX2VyvKMz+f4dDBUmMGc4/PIl3Ajxw\n"
            + "HAjhhXxJQgkW2BtDeV1kF2yLlx41zlpOJB7+exkSsZqKviBhA89GWhq18I5NKGW9\n"
            + "qeyVGAzwqXNeLvV6xVdqF01zFdZgp6EqTVVMoaDFrI4hM2CPiAjaUhp/oqYARMrN\n"
            + "Zb5DLhs1PmwsQMG8rU5XtgzXMCd2z0zDMzWnNMxz9QCYunDqm+yJQbZDvtttfy9t\n"
            + "ZwZKLsj1YgrA8XheIsKISJRi+CHdja5hqyavwLe98QKBgQDqhA4S17Z58arkJwLZ\n"
            + "0tuDdG9l/7CXV2Ojx+cXqTPeGgUdVj0Lnx7pBFPN0hROxhEHE4M1rNZNOMhx6Dl+\n"
            + "tXZvL+WyJkCYrZ8bYDTHzYMnEvCgYJ2OLk5+GMz/uchwbKvhmP3fAykWg1yOYH/M\n"
            + "RslixVZSQ35kVc7aGOi55bpqVwKBgQDMTe1ZGD10DJd+Fb90+t25zqeL8WpnwJim\n"
            + "tJlZSzxcBQ8SSvSGL5JseTCmFIezX15OBfHKpc5xTnUlywxzryYrZg1I7MlacFB7\n"
            + "fvy2DGPHQliyb5Zx2XK3KyMIeVyz74HNuiAp2BuzO0b+EWhn0/6dpYV4QEH3hpV0\n"
            + "I4PEjsTuOQKBgDaWjIwYSDJ0bXn0FrbLXStpM/EDJoDj556dDo60ZQ1i8yPUChul\n"
            + "a1WEG1nCd9WqRxZllVouJCgPeqEBFDkJVkslVAs22jxv1aRSrZaAoPG8d+Rs+N+6\n"
            + "qayyay1velepBA1cRmPd4XeLFkVR8w2CwKfMFX7KlSYXzzF3MNzsu4q7AoGBAJJu\n"
            + "5EiwjBNqlwaDFfgFevibexFd1pNIwuDxntwWhcu6wIOu/7ZR0JQ5BLp1CpJxL4mi\n"
            + "zxwdXWtu/Z45+9HK3wPKIIl9VhChYb4yVXUySi3eiu5R9rXhUkyg+XowalZ5u0K2\n"
            + "PilfwPLk8MxXs8p/cwaRRanb/KwqZWKZte8jGVlZAoGBAJ771RDYjiqW8xnRbFTz\n"
            + "rxCibirm6nkOYDCjxOXrdIMyAnGyfG3Z/q3btUQY4f13bldh01uEDO3MtRuGuqd2\n"
            + "LGeSAlLG6D9M/zHI+Rz/aQYC0quTZt4IkcWSPyuumwZrtv5stK4/soScqSIROoXR\n"
            + "xc21WTP7JcKLERB6iFiL9upH\n"
            + "-----END PRIVATE KEY-----\n";

    private static final int BUFFER_SIZE = 64 * 1024;

    private static boolean isBoringSSL() {
        return SSL.versionString().startsWith("BoringSSL");
    }

    /**
     * Whether the native library knows ML-DSA as a signature algorithm of TLS. Some BoringSSL revisions (for example
     * the one of the FIPS flavour) can parse ML-DSA keys but reject its id, so just loading a key is not enough.
     */
    private static boolean isMlDsaSupportedInTls() throws Exception {
        long ctx = SSLContext.make(SSL.SSL_PROTOCOL_ALL, SSL.SSL_MODE_CLIENT);
        try {
            return SSLContext.setVerifyAlgorithmPrefs(ctx, new int[] { ML_DSA_44 });
        } finally {
            SSL.clearError();
            SSLContext.free(ctx);
        }
    }

    @Test
    public void testInvalidArguments() throws Exception {
        long ctx = SSLContext.make(SSL.SSL_PROTOCOL_ALL, SSL.SSL_MODE_CLIENT);
        long ssl = SSL.newSSL(ctx, false);
        try {
            assertThrows(NullPointerException.class, () -> SSLContext.setVerifyAlgorithmPrefs(ctx, null));
            assertThrows(NullPointerException.class, () -> SSL.setVerifyAlgorithmPrefs(ssl, null));
            assertThrows(IllegalArgumentException.class, () -> SSLContext.setVerifyAlgorithmPrefs(ctx, new int[0]));
            assertThrows(IllegalArgumentException.class, () -> SSL.setVerifyAlgorithmPrefs(ssl, new int[0]));
            for (int invalid : new int[] { -1, 0x10000 }) {
                assertThrows(IllegalArgumentException.class,
                        () -> SSLContext.setVerifyAlgorithmPrefs(ctx, new int[] { ECDSA_SECP256R1_SHA256, invalid }));
                assertThrows(IllegalArgumentException.class,
                        () -> SSL.setVerifyAlgorithmPrefs(ssl, new int[] { ECDSA_SECP256R1_SHA256, invalid }));
            }
        } finally {
            SSL.freeSSL(ssl);
            SSLContext.free(ctx);
        }
    }

    @Test
    public void testSetVerifyAlgorithmPrefs() throws Exception {
        long ctx = SSLContext.make(SSL.SSL_PROTOCOL_ALL, SSL.SSL_MODE_CLIENT);
        long ssl = SSL.newSSL(ctx, false);
        try {
            // Only BoringSSL supports it. Use classical algorithms, as revisions that don't know ML-DSA reject its id.
            int[] prefs = { ECDSA_SECP256R1_SHA256, RSA_PSS_RSAE_SHA256 };
            assertEquals(isBoringSSL(), SSLContext.setVerifyAlgorithmPrefs(ctx, prefs));
            assertEquals(isBoringSSL(), SSL.setVerifyAlgorithmPrefs(ssl, prefs));
        } finally {
            SSL.freeSSL(ssl);
            SSLContext.free(ctx);
        }
    }

    @Test
    public void testRejectedAlgorithms() throws Exception {
        long ctx = SSLContext.make(SSL.SSL_PROTOCOL_ALL, SSL.SSL_MODE_CLIENT);
        long ssl = SSL.newSSL(ctx, false);
        try {
            // A duplicate and an id that is no signature algorithm are rejected without an exception.
            for (int[] rejected : new int[][] {
                    { ECDSA_SECP256R1_SHA256, ECDSA_SECP256R1_SHA256 }, { ECDSA_SECP256R1_SHA256, 0xFFFF } }) {
                assertFalse(SSLContext.setVerifyAlgorithmPrefs(ctx, rejected));
                assertFalse(SSL.setVerifyAlgorithmPrefs(ssl, rejected));
            }
        } finally {
            // The native library leaves an error behind, which would make a later handshake of this thread fail.
            SSL.clearError();
            SSL.freeSSL(ssl);
            SSLContext.free(ctx);
        }
    }

    @Test
    public void testRestrictedPrefsRejectServerCertificate() throws Exception {
        assumeTrue(isBoringSSL());
        long serverCtx = newServerContext();
        long clientCtx = newClientContext();
        try {
            assertTrue(SSLContext.setVerifyAlgorithmPrefs(clientCtx, new int[] { ECDSA_SECP256R1_SHA256 }));
            // The server only has an RSA key.
            assertTrue(handshake(clientCtx, serverCtx, null, RSA_CERT, RSA_KEY)
                    .contains(NO_COMMON_SIGNATURE_ALGORITHMS));
        } finally {
            SSLContext.free(clientCtx);
            SSLContext.free(serverCtx);
        }
    }

    @Test
    public void testPrefsOfSslOverrideTheOnesOfContext() throws Exception {
        assumeTrue(isBoringSSL());
        long serverCtx = newServerContext();
        long clientCtx = newClientContext();
        try {
            assertTrue(SSLContext.setVerifyAlgorithmPrefs(clientCtx, new int[] { ECDSA_SECP256R1_SHA256 }));
            assertEquals("TLSv1.3",
                    handshake(clientCtx, serverCtx, new int[] { RSA_PSS_RSAE_SHA256 }, RSA_CERT, RSA_KEY));
        } finally {
            SSLContext.free(clientCtx);
            SSLContext.free(serverCtx);
        }
    }

    @Test
    public void testMlDsaServerKeyIsAcceptedByDefault() throws Exception {
        assumeTrue(isBoringSSL() && isMlDsaSupportedInTls());
        long serverCtx = newServerContext();
        long clientCtx = newClientContext();
        try {
            assertEquals("TLSv1.3", handshake(clientCtx, serverCtx, null, ML_DSA_CERT, ML_DSA_KEY));
        } finally {
            SSLContext.free(clientCtx);
            SSLContext.free(serverCtx);
        }
    }

    @Test
    public void testMlDsaServerKeyIsRejectedWithClassicalPrefs() throws Exception {
        assumeTrue(isBoringSSL() && isMlDsaSupportedInTls());
        long serverCtx = newServerContext();
        long clientCtx = newClientContext();
        try {
            assertTrue(SSLContext.setVerifyAlgorithmPrefs(clientCtx, CLASSICAL_PREFS));
            String handshake = handshake(clientCtx, serverCtx, null, ML_DSA_CERT, ML_DSA_KEY);
            assertThat(handshake).contains(NO_COMMON_SIGNATURE_ALGORITHMS);
        } finally {
            SSLContext.free(clientCtx);
            SSLContext.free(serverCtx);
        }
    }

    @Test
    public void testMlDsaServerKeyIsAcceptedWithContextPrefs() throws Exception {
        assumeTrue(isBoringSSL() && isMlDsaSupportedInTls());
        long serverCtx = newServerContext();
        long clientCtx = newClientContext();
        try {
            assertTrue(SSLContext.setVerifyAlgorithmPrefs(clientCtx, ML_DSA_PREFS));
            assertEquals("TLSv1.3", handshake(clientCtx, serverCtx, null, ML_DSA_CERT, ML_DSA_KEY));
        } finally {
            SSLContext.free(clientCtx);
            SSLContext.free(serverCtx);
        }
    }

    @Test
    public void testMlDsaServerKeyIsAcceptedWithSslPrefs() throws Exception {
        assumeTrue(isBoringSSL() && isMlDsaSupportedInTls());
        long serverCtx = newServerContext();
        long clientCtx = newClientContext();
        try {
            assertEquals("TLSv1.3", handshake(clientCtx, serverCtx, ML_DSA_PREFS, ML_DSA_CERT, ML_DSA_KEY));
        } finally {
            SSLContext.free(clientCtx);
            SSLContext.free(serverCtx);
        }
    }

    @Test
    public void testClassicalClientCertificateIsAccepted() throws Exception {
        assumeTrue(isBoringSSL());
        long serverCtx = newMutualServerContext();
        long clientCtx = newClientContext();
        try {
            // Makes sure that the failures of the tests with an ML-DSA client certificate are not caused by the setup.
            assertEquals("TLSv1.3", handshake(clientCtx, serverCtx, null, null, RSA_CERT, RSA_KEY, RSA_CERT, RSA_KEY));
        } finally {
            SSLContext.free(clientCtx);
            SSLContext.free(serverCtx);
        }
    }

    @Test
    public void testMlDsaClientCertificateIsAcceptedByDefault() throws Exception {
        assumeTrue(isBoringSSL() && isMlDsaSupportedInTls());
        long serverCtx = newMutualServerContext();
        long clientCtx = newClientContext();
        try {
            // The server offers ML-DSA by default when it asks for the certificate.
            assertEquals("TLSv1.3", handshake(
                    clientCtx, serverCtx, null, null, RSA_CERT, RSA_KEY, ML_DSA_CERT, ML_DSA_KEY));
        } finally {
            SSLContext.free(clientCtx);
            SSLContext.free(serverCtx);
        }
    }

    @Test
    public void testMlDsaClientCertificateIsRejectedWithClassicalServerPrefs() throws Exception {
        assumeTrue(isBoringSSL() && isMlDsaSupportedInTls());
        long serverCtx = newMutualServerContext();
        long clientCtx = newClientContext();
        try {
            // The server does not offer ML-DSA when it asks for the certificate, so the client can't use its one.
            String handshake = handshake(
                    clientCtx, serverCtx, null, CLASSICAL_PREFS, RSA_CERT, RSA_KEY, ML_DSA_CERT, ML_DSA_KEY);
            assertThat(handshake).contains(NO_COMMON_SIGNATURE_ALGORITHMS);
        } finally {
            SSLContext.free(clientCtx);
            SSLContext.free(serverCtx);
        }
    }

    @Test
    public void testMlDsaClientCertificateIsAcceptedWithServerPrefs() throws Exception {
        assumeTrue(isBoringSSL() && isMlDsaSupportedInTls());
        long serverCtx = newMutualServerContext();
        long clientCtx = newClientContext();
        try {
            // The client needs no setup, it signs with ML-DSA by default once the server offers it.
            assertEquals("TLSv1.3", handshake(
                    clientCtx, serverCtx, null, ML_DSA_PREFS, RSA_CERT, RSA_KEY, ML_DSA_CERT, ML_DSA_KEY));
        } finally {
            SSLContext.free(clientCtx);
            SSLContext.free(serverCtx);
        }
    }

    private static long newServerContext() throws Exception {
        return SSLContext.make(SSL.SSL_PROTOCOL_ALL, SSL.SSL_MODE_SERVER);
    }

    /**
     * A server that requires a certificate of the client.
     */
    private static long newMutualServerContext() throws Exception {
        long ctx = newServerContext();
        SSLContext.setVerify(ctx, SSL.SSL_CVERIFY_REQUIRED, 10);
        // Trust the self-signed certificate (required by BoringSSL, which always uses the verifier).
        SSLContext.setCertVerifyCallback(ctx, new CertificateVerifier() {
            @Override
            public int verify(long ssl, byte[][] x509, String authAlgorithm) {
                return X509_V_OK;
            }
        });
        return ctx;
    }

    private static long newClientContext() throws Exception {
        long ctx = SSLContext.make(SSL.SSL_PROTOCOL_ALL, SSL.SSL_MODE_CLIENT);
        SSLContext.setVerify(ctx, SSL.SSL_CVERIFY_NONE, 10);
        // Trust the self-signed certificate (required by BoringSSL, which always uses the verifier).
        SSLContext.setCertVerifyCallback(ctx, new CertificateVerifier() {
            @Override
            public int verify(long ssl, byte[][] x509, String authAlgorithm) {
                return X509_V_OK;
            }
        });
        return ctx;
    }

    /**
     * Runs a handshake between a client and a server in memory.
     *
     * @param clientPrefs the verify algorithms to set on the client {@code SSL}, or {@code null} to keep the ones of
     *                    the context.
     * @return the negotiated protocol, or {@code "failed: <error>"} if the handshake failed.
     */
    private static String handshake(long clientCtx, long serverCtx, int[] clientPrefs, String cert, String key)
            throws Exception {
        return handshake(clientCtx, serverCtx, clientPrefs, null, cert, key, null, null);
    }

    /**
     * Runs a handshake between a client and a server in memory, where the client can present a certificate.
     *
     * @param serverPrefs the verify algorithms to set on the server {@code SSL}, or {@code null} to keep the ones of
     *                    the context. They decide which signature algorithms of a client certificate are accepted.
     * @param clientCert the certificate of the client, or {@code null} if it has none.
     * @return the negotiated protocol, or {@code "failed: <error>"} if the handshake failed.
     */
    private static String handshake(long clientCtx, long serverCtx, int[] clientPrefs, int[] serverPrefs,
                                    String serverCert, String serverKey, String clientCert, String clientKey)
            throws Exception {
        long client = SSL.newSSL(clientCtx, false);
        long server = SSL.newSSL(serverCtx, true);
        try {
            if (clientPrefs != null && !SSL.setVerifyAlgorithmPrefs(client, clientPrefs)) {
                return "failed: the algorithms were rejected";
            }
            if (serverPrefs != null && !SSL.setVerifyAlgorithmPrefs(server, serverPrefs)) {
                return "failed: the algorithms were rejected";
            }
            long clientBio = SSL.bioNewByteBuffer(client, BUFFER_SIZE);
            long serverBio = SSL.bioNewByteBuffer(server, BUFFER_SIZE);
            setKeyMaterial(server, serverCert, serverKey);
            if (clientCert != null) {
                setKeyMaterial(client, clientCert, clientKey);
            }

            ByteBuffer clientToServer = emptyBuffer();
            ByteBuffer serverToClient = emptyBuffer();
            for (int i = 0; i < 10; i++) {
                int clientState = doHandshake(client, clientBio, serverToClient);
                if (clientState < 0) {
                    return "failed: " + SSL.getLastError();
                }
                clientToServer = append(clientToServer, flush(clientBio));
                int serverState = doHandshake(server, serverBio, clientToServer);
                if (serverState < 0) {
                    return "failed: " + SSL.getLastError();
                }
                serverToClient = append(serverToClient, flush(serverBio));
                if (clientState == 1 && serverState == 1) {
                    return SSL.getVersion(client);
                }
            }
            return "failed: handshake did not complete";
        } finally {
            // A failed handshake or rejected algorithms leave errors behind, which would make a later handshake of
            // this thread fail.
            SSL.clearError();
            SSL.freeSSL(client);
            SSL.freeSSL(server);
        }
    }

    private static void setKeyMaterial(long ssl, String cert, String key) throws Exception {
        long certBio = toBio(cert);
        long keyBio = toBio(key);
        long chain = 0;
        long privateKey = 0;
        try {
            chain = SSL.parseX509Chain(certBio);
            privateKey = SSL.parsePrivateKey(keyBio, null);
            SSL.setKeyMaterial(ssl, chain, privateKey);
        } finally {
            SSL.freeX509Chain(chain);
            SSL.freePrivateKey(privateKey);
            SSL.freeBIO(certBio);
            SSL.freeBIO(keyBio);
        }
    }

    private static long toBio(String pem) throws Exception {
        byte[] bytes = pem.getBytes(StandardCharsets.US_ASCII);
        ByteBuffer buffer = ByteBuffer.allocateDirect(bytes.length);
        buffer.put(bytes);
        long bio = SSL.newMemBIO();
        assertEquals(bytes.length, SSL.bioWrite(bio, Buffer.address(buffer), bytes.length));
        return bio;
    }

    /**
     * Feeds all readable bytes of {@code in} to the {@code SSL} and advances the handshake.
     *
     * @return 1 if the handshake completed, 0 if it needs more data and -1 if it failed.
     */
    private static int doHandshake(long ssl, long bio, ByteBuffer in) {
        int length = in.remaining();
        SSL.bioSetByteBuffer(bio, Buffer.address(in) + in.position(), length, false);
        int result = SSL.doHandshake(ssl);
        in.position(in.position() + length - SSL.bioLengthByteBuffer(bio));
        SSL.bioClearByteBuffer(bio);
        if (result == 1) {
            return 1;
        }
        int error = SSL.getError(ssl, result);
        return error == SSL.SSL_ERROR_WANT_READ || error == SSL.SSL_ERROR_WANT_WRITE ? 0 : -1;
    }

    /**
     * Returns the bytes the {@code SSL} wrote during the handshake.
     */
    private static ByteBuffer flush(long bio) {
        ByteBuffer out = ByteBuffer.allocateDirect(BUFFER_SIZE);
        SSL.bioSetByteBuffer(bio, Buffer.address(out), out.capacity(), true);
        int written = SSL.bioFlushByteBuffer(bio);
        SSL.bioClearByteBuffer(bio);
        out.limit(written);
        return out;
    }

    private static ByteBuffer append(ByteBuffer remaining, ByteBuffer data) {
        // Never allocate an empty buffer, its address may be 0 which is rejected by bioSetByteBuffer.
        ByteBuffer buffer = ByteBuffer.allocateDirect(Math.max(1, remaining.remaining() + data.remaining()));
        buffer.put(remaining).put(data).flip();
        return buffer;
    }

    private static ByteBuffer emptyBuffer() {
        ByteBuffer buffer = ByteBuffer.allocateDirect(1);
        buffer.limit(0);
        return buffer;
    }
}

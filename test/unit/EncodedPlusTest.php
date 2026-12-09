<?php

class EncodedPlusTest extends TestBase
{
    const ACCESS_KEY_ID = 'th3K3y';
    const SECRET = 'very_secure';
    const DATE = '20110909T233600Z';

    /**
     * @test
     * @dataProvider signedRequestProvider
     */
    public function itShouldAuthenticateRequestSignedKeepingEncodedPlus($requestUri, $legacySignature, $keepSignature)
    {
        $accessKeyId = $this->authenticateWithSignature($requestUri, $keepSignature);
        $this->assertEquals(self::ACCESS_KEY_ID, $accessKeyId);
    }

    /**
     * @test
     * @dataProvider signedRequestProvider
     */
    public function itShouldAuthenticateRequestSignedWithPlusAsSpace($requestUri, $legacySignature, $keepSignature)
    {
        $accessKeyId = $this->authenticateWithSignature($requestUri, $legacySignature);
        $this->assertEquals(self::ACCESS_KEY_ID, $accessKeyId);
    }

    /**
     * @test
     * @dataProvider signedRequestProvider
     */
    public function itShouldKeepSigningWithPlusAsSpace($requestUri, $legacySignature, $keepSignature)
    {
        $headers = $this->createEscher('us-east-1/host/aws4_request', $this->createDate())->signRequest(
            self::ACCESS_KEY_ID, self::SECRET, 'GET', 'http://example.com' . $requestUri, ''
        );
        $expectedAuth = 'EMS-HMAC-SHA256 Credential=th3K3y/20110909/us-east-1/host/aws4_request, SignedHeaders=host;x-ems-date, Signature=' . $legacySignature;
        $this->assertEquals($expectedAuth, $headers['x-ems-auth']);
    }

    public function signedRequestProvider()
    {
        return array(
            'encoded plus in value' => array(
                '/entities/custom/bookmarked_reward?customer=jane%2B1%40example.com',
                '92dc3fe772250fe1cf353b4a5cea0731daa3507133979ff6d84845be73d7abec',
                '14a2ae04640ea684a7467919139cf19b5cdf2b0522d638b51fc21eeed693fde1',
            ),
            'encoded plus at the start of value' => array(
                '/customers?mobile_phone=%2B15550100&match=exact',
                '6b167618b3383332e93b64741525e908fc0018b3040748c6a26e5a096880fa29',
                '6059e9c9c167a06bde6db44e8d3a9ec18ada169ff1deb2d4d011b3509e2ac0b3',
            ),
            'encoded plus in key' => array(
                '/path?a%2Bb=c&x=y',
                'c33eb8710d31faaadc799ae1800d99c3cbbc87d701a1d3f0ddad3c68ebc96c5f',
                'e906cbaf1900bf81160a330d4a721dfee3592b0fe358e98f770476f2e8551c8d',
            ),
            'encoded plus and encoded space' => array(
                '/path?q=a%2Bb%20c',
                'e190c1135286051e57ef54d5c90bd99b25605bed4f1fb0509542cb9d88c9fd22',
                '7e19b29dacfc57e499ab5e6a20df1b7b8d08ef1643661cf9b63b01b529828b14',
            ),
            'literal plus is a space' => array(
                '/path?q=a+b',
                '91e4bfa4e64eeb2686e0c250dd0d205c91ccca9cdca4d95843072b808f435740',
                '91e4bfa4e64eeb2686e0c250dd0d205c91ccca9cdca4d95843072b808f435740',
            ),
        );
    }

    /**
     * @test
     */
    public function itShouldRejectTamperedValueSignedKeepingEncodedPlus()
    {
        $this->assertSignaturesDoNotMatch(
            '/entities/custom/bookmarked_reward?customer=jane%2B2%40example.com',
            '14a2ae04640ea684a7467919139cf19b5cdf2b0522d638b51fc21eeed693fde1'
        );
    }

    /**
     * @test
     */
    public function itShouldRejectTamperedValueSignedWithPlusAsSpace()
    {
        $this->assertSignaturesDoNotMatch(
            '/entities/custom/bookmarked_reward?customer=jane%2B2%40example.com',
            '92dc3fe772250fe1cf353b4a5cea0731daa3507133979ff6d84845be73d7abec'
        );
    }

    /**
     * @test
     */
    public function itShouldRejectWrongSignatureWithEncodedPlus()
    {
        $this->assertSignaturesDoNotMatch(
            '/customers?mobile_phone=%2B15550100&match=exact',
            'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'
        );
    }

    /**
     * @test
     */
    public function itShouldRejectWrongSignatureWithoutEncodedPlus()
    {
        $this->assertSignaturesDoNotMatch(
            '/path?q=a+b',
            'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'
        );
    }

    /**
     * @test
     */
    public function itShouldKeepUrlEncodingQueryStringWithPlusAsSpace()
    {
        $this->assertEquals('customer=jane%201%40example.com', EscherRequestCanonicalizer::urlEncodeQueryString('customer=jane%2B1%40example.com'));
        $this->assertEquals('a%20b=c%20d', EscherRequestCanonicalizer::urlEncodeQueryString('a+b=c+d'));
        $this->assertEquals('a=1&b=2', EscherRequestCanonicalizer::urlEncodeQueryString('b=2&a=1'));
        $this->assertEquals('', EscherRequestCanonicalizer::urlEncodeQueryString(''));
    }

    /**
     * @test
     */
    public function itShouldUrlEncodeQueryStringKeepingEncodedPlus()
    {
        $this->assertEquals('customer=jane%2B1%40example.com', EscherRequestCanonicalizer::urlEncodeQueryStringKeepingEncodedPlus('customer=jane%2B1%40example.com'));
        $this->assertEquals('a%2Bb=c', EscherRequestCanonicalizer::urlEncodeQueryStringKeepingEncodedPlus('a%2Bb=c'));
        $this->assertEquals('q=a%20b', EscherRequestCanonicalizer::urlEncodeQueryStringKeepingEncodedPlus('q=a+b'));
        $this->assertEquals('', EscherRequestCanonicalizer::urlEncodeQueryStringKeepingEncodedPlus(''));
    }

    /**
     * @test
     */
    public function itShouldValidatePresignedUrlSignedWithPlusAsSpace()
    {
        $presignedUrl = $this->createEscher('us-east-1/host/aws4_request', $this->createDate())
            ->presignUrl(self::ACCESS_KEY_ID, self::SECRET, 'http://example.com/path?q=a%2Bb&x=y', 300);

        $accessKeyId = $this->authenticatePresignedUrl($presignedUrl);
        $this->assertEquals(self::ACCESS_KEY_ID, $accessKeyId);
    }

    /**
     * @test
     */
    public function itShouldValidatePresignedUrlSignedKeepingEncodedPlus()
    {
        $escher = $this->createEscher('us-east-1/host/aws4_request', $this->createDate());
        $presignedUrl = $escher->presignUrl(self::ACCESS_KEY_ID, self::SECRET, 'http://example.com/path?q=a%2Bb&x=y', 300);
        $unsignedUrl = preg_replace('/&X-EMS-Signature=[a-f0-9]{64}$/', '', $presignedUrl);
        $keepSignature = $escher->getSignatureKeepingEncodedPlus(
            self::SECRET, $this->createDate(), 'GET', $unsignedUrl, Escher::UNSIGNED_PAYLOAD, array('host' => 'example.com'), array('host')
        );
        $this->assertNotEquals(substr($presignedUrl, -64), $keepSignature);

        $accessKeyId = $this->authenticatePresignedUrl($unsignedUrl . '&X-EMS-Signature=' . $keepSignature);
        $this->assertEquals(self::ACCESS_KEY_ID, $accessKeyId);
    }

    /**
     * @test
     */
    public function itShouldRejectTamperedPresignedUrlWithEncodedPlus()
    {
        $presignedUrl = $this->createEscher('us-east-1/host/aws4_request', $this->createDate())
            ->presignUrl(self::ACCESS_KEY_ID, self::SECRET, 'http://example.com/path?q=a%2Bb&x=y', 300);
        $tamperedUrl = str_replace('x=y', 'x=z', $presignedUrl);

        try {
            $this->authenticatePresignedUrl($tamperedUrl);
            $this->fail('Should fail to validate!');
        } catch (EscherException $exception) {
            $this->assertEquals('The signatures do not match', $exception->getMessage());
        }
    }

    private function assertSignaturesDoNotMatch($requestUri, $signature)
    {
        try {
            $this->authenticateWithSignature($requestUri, $signature);
            $this->fail('Should fail to validate!');
        } catch (EscherException $exception) {
            $this->assertEquals('The signatures do not match', $exception->getMessage());
        }
    }

    private function authenticateWithSignature($requestUri, $signature)
    {
        $serverVars = array(
            'HTTP_X_EMS_DATE' => self::DATE,
            'HTTP_X_EMS_AUTH' => 'EMS-HMAC-SHA256 Credential=th3K3y/20110909/us-east-1/host/aws4_request, SignedHeaders=host;x-ems-date, Signature=' . $signature,
            'REQUEST_TIME'    => $this->createDate()->format('U'),
            'REQUEST_METHOD'  => 'GET',
            'HTTP_HOST'       => 'example.com',
            'REQUEST_URI'     => $requestUri,
            'HTTPS'           => '',
            'SERVER_PORT'     => '80',
            'SERVER_NAME'     => 'example.com',
        );
        $keyDB = array(self::ACCESS_KEY_ID => self::SECRET);
        return $this->createEscher('us-east-1/host/aws4_request', $this->createDate())
            ->authenticate($keyDB, $serverVars, '');
    }

    private function authenticatePresignedUrl($presignedUrl)
    {
        $serverVars = array(
            'REQUEST_TIME'    => $this->createDate()->format('U'),
            'REQUEST_METHOD'  => 'GET',
            'HTTP_HOST'       => 'example.com',
            'REQUEST_URI'     => substr($presignedUrl, strlen('http://example.com')),
            'HTTPS'           => '',
            'SERVER_PORT'     => '80',
            'SERVER_NAME'     => 'example.com',
        );
        $keyDB = array(self::ACCESS_KEY_ID => self::SECRET);
        return $this->createEscher('us-east-1/host/aws4_request', $this->createDate())
            ->authenticate($keyDB, $serverVars, '');
    }

    private function createDate()
    {
        return new DateTime(self::DATE, new DateTimeZone('UTC'));
    }
}

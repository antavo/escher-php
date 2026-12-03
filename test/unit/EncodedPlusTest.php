<?php

use Escher\Escher;
use Escher\Exception;
use Escher\RequestCanonicalizer;
use Escher\Utils;


class EncodedPlusTest extends TestBase
{
    const ACCESS_KEY_ID = 'th3K3y';
    const SECRET = 'very_secure';
    const DATE = '20110909T233600Z';

    /**
     * @test
     * @dataProvider encodedPlusProvider
     * @param string $requestUri
     * @param string $legacySignature
     * @param string $keepSignature
     * @throws Exception
     */
    public function itShouldAuthenticateRequestSignedWithEncodedPlusKept($requestUri, $legacySignature, $keepSignature)
    {
        $accessKeyId = $this->createEscher()->authenticate($this->getKeyDB(), $this->createServerVars($requestUri, $keepSignature), '');
        $this->assertEquals(self::ACCESS_KEY_ID, $accessKeyId);
    }

    /**
     * @test
     * @dataProvider encodedPlusProvider
     * @param string $requestUri
     * @param string $legacySignature
     * @param string $keepSignature
     * @throws Exception
     */
    public function itShouldStillAuthenticateRequestSignedWithPlusTreatedAsSpace($requestUri, $legacySignature, $keepSignature)
    {
        $accessKeyId = $this->createEscher()->authenticate($this->getKeyDB(), $this->createServerVars($requestUri, $legacySignature), '');
        $this->assertEquals(self::ACCESS_KEY_ID, $accessKeyId);
    }

    /**
     * @test
     * @dataProvider encodedPlusProvider
     * @param string $requestUri
     * @param string $legacySignature
     * @param string $keepSignature
     */
    public function itShouldStillSignRequestWithPlusTreatedAsSpace($requestUri, $legacySignature, $keepSignature)
    {
        $headers = $this->createEscher()->signRequest(
            self::ACCESS_KEY_ID,
            self::SECRET,
            'GET',
            'http://example.com' . $requestUri,
            '',
            array(),
            array('host', 'x-ems-date'),
            Utils::parseLongDate(self::DATE)
        );
        $this->assertStringEndsWith('Signature=' . $legacySignature, $headers['x-ems-auth']);
    }

    /**
     * @test
     * @dataProvider encodedPlusProvider
     * @param string $requestUri
     * @param string $legacySignature
     * @param string $keepSignature
     */
    public function itShouldRejectTamperedRequestUri($requestUri, $legacySignature, $keepSignature)
    {
        $tamperedRequestUri = str_replace('%2B', '%2C', $requestUri);
        if ($tamperedRequestUri === $requestUri) {
            $tamperedRequestUri = $requestUri . '&tampered=1';
        }
        $this->assertSignatureRejected($tamperedRequestUri, $keepSignature);
        $this->assertSignatureRejected($tamperedRequestUri, $legacySignature);
    }

    /**
     * @test
     */
    public function itShouldRejectWrongSignature()
    {
        $this->assertSignatureRejected('/customers?mobile_phone=%2B15550100&match=exact', str_repeat('f', 64));
    }

    public function encodedPlusProvider()
    {
        return array(
            'encoded plus in value with encoded at sign' => array(
                '/entities/custom/bookmarked_reward?customer=jane%2B1%40example.com',
                '92dc3fe772250fe1cf353b4a5cea0731daa3507133979ff6d84845be73d7abec',
                '14a2ae04640ea684a7467919139cf19b5cdf2b0522d638b51fc21eeed693fde1',
            ),
            'encoded plus in value with other param' => array(
                '/customers?mobile_phone=%2B15550100&match=exact',
                '6b167618b3383332e93b64741525e908fc0018b3040748c6a26e5a096880fa29',
                '6059e9c9c167a06bde6db44e8d3a9ec18ada169ff1deb2d4d011b3509e2ac0b3',
            ),
            'encoded plus in key' => array(
                '/path?a%2Bb=c&x=y',
                'c33eb8710d31faaadc799ae1800d99c3cbbc87d701a1d3f0ddad3c68ebc96c5f',
                'e906cbaf1900bf81160a330d4a721dfee3592b0fe358e98f770476f2e8551c8d',
            ),
            'encoded plus and encoded space in value' => array(
                '/path?q=a%2Bb%20c',
                'e190c1135286051e57ef54d5c90bd99b25605bed4f1fb0509542cb9d88c9fd22',
                '7e19b29dacfc57e499ab5e6a20df1b7b8d08ef1643661cf9b63b01b529828b14',
            ),
        );
    }

    /**
     * @test
     * @throws Exception
     */
    public function itShouldAuthenticateRequestWithLiteralPlus()
    {
        $accessKeyId = $this->createEscher()->authenticate(
            $this->getKeyDB(),
            $this->createServerVars('/path?q=a+b', '91e4bfa4e64eeb2686e0c250dd0d205c91ccca9cdca4d95843072b808f435740'),
            ''
        );
        $this->assertEquals(self::ACCESS_KEY_ID, $accessKeyId);
    }

    /**
     * @test
     */
    public function itShouldKeepUrlEncodeQueryStringUnchanged()
    {
        $this->assertEquals('customer=jane%201%40example.com', RequestCanonicalizer::urlEncodeQueryString('customer=jane%2B1%40example.com'));
        $this->assertEquals('customer=jane%201%40example.com', RequestCanonicalizer::urlEncodeQueryString('customer=jane+1%40example.com'));
    }

    /**
     * @test
     */
    public function itShouldKeepUrlEncodedPlusWhenAskedTo()
    {
        $this->assertEquals('customer=jane%2B1%40example.com', RequestCanonicalizer::urlEncodeQueryStringKeepingEncodedPlus('customer=jane%2B1%40example.com'));
        $this->assertEquals('a%2Bb=c', RequestCanonicalizer::urlEncodeQueryStringKeepingEncodedPlus('a%2Bb=c'));
    }

    /**
     * @test
     */
    public function itShouldTurnEncodedPlusIntoSpaceInUnchangedUrlEncodeQueryString()
    {
        $this->assertEquals('q=a%20b%20c', RequestCanonicalizer::urlEncodeQueryString('q=a%2Bb%20c'));
        $this->assertEquals('q=a%2Bb%20c', RequestCanonicalizer::urlEncodeQueryStringKeepingEncodedPlus('q=a%2Bb%20c'));
    }

    /**
     * @test
     * @throws Exception
     */
    public function itShouldValidatePresignedUrlWithEncodedPlusInAnotherQueryParam()
    {
        $date = Utils::parseLongDate(self::DATE);
        $presignedUrl = $this->createEscher()->presignUrl(self::ACCESS_KEY_ID, self::SECRET, 'http://example.com/path?q=a%2Bb&x=y', 3600, $date);

        $accessKeyId = $this->createEscher()->authenticate($this->getKeyDB(), $this->createPresignedServerVars($presignedUrl));
        $this->assertEquals(self::ACCESS_KEY_ID, $accessKeyId);
    }

    /**
     * @test
     * @throws Exception
     */
    public function itShouldValidatePresignedUrlSignedWithEncodedPlusKept()
    {
        $date = Utils::parseLongDate(self::DATE);
        $presignedUrl = $this->createEscher()->presignUrl(self::ACCESS_KEY_ID, self::SECRET, 'http://example.com/path?q=a%2Bb&x=y', 3600, $date);
        $unsignedUrl = preg_replace('/&X-EMS-Signature=[a-f0-9]{64}$/', '', $presignedUrl);
        list($keepSignature) = $this->createEscher()->getSignatureKeepingEncodedPlus(
            self::SECRET,
            $date,
            'GET',
            $unsignedUrl,
            Escher::UNSIGNED_PAYLOAD,
            array('host' => 'example.com'),
            array('host')
        );

        $accessKeyId = $this->createEscher()->authenticate($this->getKeyDB(), $this->createPresignedServerVars($unsignedUrl . '&X-EMS-Signature=' . $keepSignature));
        $this->assertEquals(self::ACCESS_KEY_ID, $accessKeyId);
    }

    /**
     * @test
     */
    public function itShouldRejectPresignedUrlWithTamperedQuery()
    {
        $date = Utils::parseLongDate(self::DATE);
        $presignedUrl = $this->createEscher()->presignUrl(self::ACCESS_KEY_ID, self::SECRET, 'http://example.com/path?q=a%2Bb&x=y', 3600, $date);
        $tamperedUrl = str_replace('x=y', 'x=z', $presignedUrl);

        try {
            $this->createEscher()->authenticate($this->getKeyDB(), $this->createPresignedServerVars($tamperedUrl));
            $this->fail('Should fail to validate!');
        } catch (Exception $ex) {
            $this->assertEquals('The signatures do not match', $ex->getMessage());
            $this->assertEquals(6001, $ex->getCode());
        }
    }

    private function assertSignatureRejected($requestUri, $signature)
    {
        try {
            $this->createEscher()->authenticate($this->getKeyDB(), $this->createServerVars($requestUri, $signature), '');
            $this->fail('Should fail to validate!');
        } catch (Exception $ex) {
            $this->assertEquals('The signatures do not match', $ex->getMessage());
            $this->assertEquals(6001, $ex->getCode());
        }
    }

    private function getKeyDB()
    {
        return array(self::ACCESS_KEY_ID => self::SECRET);
    }

    private function createServerVars($requestUri, $signature)
    {
        return array(
            'HTTP_X_EMS_DATE' => self::DATE,
            'HTTP_X_EMS_AUTH' => 'EMS-HMAC-SHA256 Credential=' . self::ACCESS_KEY_ID . '/20110909/us-east-1/host/aws4_request, SignedHeaders=host;x-ems-date, Signature=' . $signature,
            'REQUEST_TIME'    => Utils::parseLongDate(self::DATE)->format('U'),
            'REQUEST_METHOD'  => 'GET',
            'HTTP_HOST'       => 'example.com',
            'REQUEST_URI'     => $requestUri,
            'HTTPS'           => '',
            'SERVER_PORT'     => '80',
            'SERVER_NAME'     => 'example.com',
        );
    }

    private function createPresignedServerVars($presignedUrl)
    {
        $requestUri = substr($presignedUrl, strlen('http://example.com'));
        return array(
            'REQUEST_TIME'    => Utils::parseLongDate(self::DATE)->format('U'),
            'REQUEST_METHOD'  => 'GET',
            'HTTP_HOST'       => 'example.com',
            'REQUEST_URI'     => $requestUri,
            'HTTPS'           => '',
            'SERVER_PORT'     => '80',
            'SERVER_NAME'     => 'example.com',
        );
    }
}
